/*
 * Spreadtrum pmic watchdog driver
 * Copyright (C) 2020 Spreadtrum - http://www.spreadtrum.com
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * version 2 as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 */

#include <linux/alarmtimer.h>
#include <linux/bitops.h>
#include <linux/clk.h>
#include <linux/device.h>
#include <linux/err.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/regmap.h>
#include <linux/rtc.h>
#include <linux/sipc.h>
#include <uapi/linux/sched/types.h>


#define SPRD_PMIC_WDT_LOAD_LOW		0x0
#define SPRD_PMIC_WDT_LOAD_HIGH		0x4
#define SPRD_PMIC_WDT_CTRL		0x8
#define SPRD_PMIC_WDT_INT_CLR		0xc
#define SPRD_PMIC_WDT_INT_RAW		0x10
#define SPRD_PMIC_WDT_INT_MSK		0x14
#define SPRD_PMIC_WDT_CNT_LOW		0x18
#define SPRD_PMIC_WDT_CNT_HIGH		0x1c
#define SPRD_PMIC_WDT_LOCK			0x20
#define SPRD_PMIC_WDT_IRQ_LOAD_LOW		0x2c
#define SPRD_PMIC_WDT_IRQ_LOAD_HIGH		0x30

/* WDT_CTRL */
#define SPRD_PMIC_WDT_INT_EN_BIT		BIT(0)
#define SPRD_PMIC_WDT_CNT_EN_BIT		BIT(1)
#define SPRD_PMIC_WDT_NEW_VER_EN		BIT(2)
#define SPRD_PMIC_WDT_RST_EN_BIT		BIT(3)

/* WDT_INT_CLR */
#define SPRD_PMIC_WDT_INT_CLEAR_BIT		BIT(0)
#define SPRD_PMIC_WDT_RST_CLEAR_BIT		BIT(3)

/* WDT_INT_RAW */
#define SPRD_PMIC_WDT_INT_RAW_BIT		BIT(0)
#define SPRD_PMIC_WDT_RST_RAW_BIT		BIT(3)
#define SPRD_PMIC_WDT_LD_BUSY_BIT		BIT(4)

/* 1s equal to 32768 counter steps */
#define SPRD_PMIC_WDT_CNT_STEP		32768

#define SPRD_PMIC_WDT_UNLOCK_KEY		0xe551
#define SPRD_PMIC_WDT_MIN_TIMEOUT		3
#define SPRD_PMIC_WDT_MAX_TIMEOUT		60

#define SPRD_PMIC_WDT_CNT_HIGH_SHIFT		16
#define SPRD_PMIC_WDT_LOW_VALUE_MASK		GENMASK(15, 0)
#define SPRD_PMIC_WDT_LOAD_TIMEOUT		1000

#define SPRD_PMIC_WDT_TIMEOUT		60
#define SPRD_PMIC_WDT_PRETIMEOUT	0
#define SPRD_PMIC_WDT_FEEDTIME		45

#define SPRD_PMIC_WDT_CHECKTIME		40
#define SPRD_PMIC_WDT_RETRY_S		5
/*
 * The PMIC watchdog runs from the bootloader with a 300 s reset timeout
 * that ends about 280 s into the kernel boot, and only the PM firmware
 * feeds it once it has the command. Leave a margin before that point.
 */
#define SPRD_PMIC_WDT_RETRY_UNTIL_S	250
#define SPRD_PMIC_WDT_TX_TIMEOUT_MS	100
/* Register snapshots after the hand-over show the firmware reload the count. */
#define SPRD_PMIC_WDT_LOG_DELAY_S	2
#define SPRD_PMIC_WDT_LOG_READS		2
#define SPRD_PMIC_WDTEN_MAGIC "e551"
#define SPRD_PMIC_WDT_CMD_RESET		"watchdog on"
#define SPRD_PMIC_WDT_CMD_IRQ_ONLY	"watchdog rstoff"
#define SPRD_PMIC_WDTEN_MAGIC_LEN_MAX  10

#define PMIC_WDT_WAKE_UP_MS 2000

/* Test aid: an early first attempt exercises the retry path. */
static unsigned int first_attempt_s = SPRD_PMIC_WDT_CHECKTIME;
module_param(first_attempt_s, uint, 0444);
MODULE_PARM_DESC(first_attempt_s,
		 "Seconds from probe to the first PM firmware hand-over attempt (default 40)");

enum sprd_pmic_wdt_stage {
	SPRD_PMIC_WDT_ARMING,
	SPRD_PMIC_WDT_LOGGING,
};

struct sprd_pmic_wdt {
	struct regmap		*regmap;
	struct device		*dev;
	u32			base;
	bool wdten;
	struct alarm wdt_timer;
	struct kthread_worker wdt_kworker;
	struct kthread_work wdt_kwork;
	struct task_struct *wdt_thread;
	enum sprd_pmic_wdt_stage stage;
	unsigned int attempts;
	unsigned int log_reads;
	bool stopping;
};

static const char *sprd_pmic_wdt_cmd(struct sprd_pmic_wdt *wdt)
{
	return wdt->wdten ? SPRD_PMIC_WDT_CMD_RESET : SPRD_PMIC_WDT_CMD_IRQ_ONLY;
}

static int sprd_pmic_wdt_send(struct sprd_pmic_wdt *wdt)
{
	char cmd[sizeof(SPRD_PMIC_WDT_CMD_IRQ_ONLY)];
	int len, ret;

	ret = sbuf_status(SIPC_ID_PM_SYS, SMSG_CH_TTY);
	if (ret)
		return ret;

	/* The firmware parses a NUL-terminated string. */
	len = strscpy(cmd, sprd_pmic_wdt_cmd(wdt), sizeof(cmd)) + 1;
	ret = sbuf_write(SIPC_ID_PM_SYS, SMSG_CH_TTY, 0, cmd, len,
			 msecs_to_jiffies(SPRD_PMIC_WDT_TX_TIMEOUT_MS));
	if (ret < 0)
		return ret;

	return ret == len ? 0 : -EIO;
}

static int sprd_pmic_wdt_read_pair(struct sprd_pmic_wdt *wdt, u32 low_reg,
				   u32 high_reg, u32 *val)
{
	u32 low, high;
	int ret;

	ret = regmap_read(wdt->regmap, wdt->base + low_reg, &low);
	if (ret)
		return ret;

	ret = regmap_read(wdt->regmap, wdt->base + high_reg, &high);
	if (ret)
		return ret;

	*val = (high & SPRD_PMIC_WDT_LOW_VALUE_MASK) << SPRD_PMIC_WDT_CNT_HIGH_SHIFT |
	       (low & SPRD_PMIC_WDT_LOW_VALUE_MASK);
	return 0;
}

/* Read-only; INT_RAW is a raw status and does not clear on read. */
static void sprd_pmic_wdt_log_regs(struct sprd_pmic_wdt *wdt, const char *stage)
{
	u32 ctrl, int_raw, load, cnt;
	int ret;

	ret = regmap_read(wdt->regmap, wdt->base + SPRD_PMIC_WDT_CTRL, &ctrl);
	if (!ret)
		ret = regmap_read(wdt->regmap, wdt->base + SPRD_PMIC_WDT_INT_RAW,
				  &int_raw);
	if (!ret)
		ret = sprd_pmic_wdt_read_pair(wdt, SPRD_PMIC_WDT_LOAD_LOW,
					      SPRD_PMIC_WDT_LOAD_HIGH, &load);
	if (!ret)
		ret = sprd_pmic_wdt_read_pair(wdt, SPRD_PMIC_WDT_CNT_LOW,
					      SPRD_PMIC_WDT_CNT_HIGH, &cnt);
	if (ret) {
		dev_err(wdt->dev, "%s: cannot read the watchdog registers: %d\n",
			stage, ret);
		return;
	}

	dev_info(wdt->dev, "%s: ctrl %#x int_raw %#x load %u (%u s) cnt %u (%u s)\n",
		 stage, ctrl, int_raw, load, load / SPRD_PMIC_WDT_CNT_STEP,
		 cnt, cnt / SPRD_PMIC_WDT_CNT_STEP);
}

static enum alarmtimer_restart sprd_pimc_wdt_init_by_alarm(struct alarm *p, ktime_t t)
{
	struct sprd_pmic_wdt *pmic_wdt = container_of(p,
						 struct sprd_pmic_wdt,
						 wdt_timer);

	pm_wakeup_event(pmic_wdt->dev, PMIC_WDT_WAKE_UP_MS);
	kthread_queue_work(&pmic_wdt->wdt_kworker, &pmic_wdt->wdt_kwork);

	return ALARMTIMER_NORESTART;
}

/*
 * The PM channel only comes up once userspace has loaded the PM firmware,
 * which a slow boot can delay past the first attempt: retry until shortly
 * before the bootloader's watchdog timeout ends.
 */
static void sprd_pimc_wdt_work(struct kthread_work *work)
{
	struct sprd_pmic_wdt *pmic_wdt = container_of(work,
						 struct sprd_pmic_wdt,
						 wdt_kwork);
	struct device *dev = pmic_wdt->dev;
	const char *cmd = sprd_pmic_wdt_cmd(pmic_wdt);
	s64 uptime_s;
	int ret;

	if (READ_ONCE(pmic_wdt->stopping))
		return;

	if (pmic_wdt->stage == SPRD_PMIC_WDT_LOGGING) {
		sprd_pmic_wdt_log_regs(pmic_wdt, "after send");
		if (++pmic_wdt->log_reads < SPRD_PMIC_WDT_LOG_READS)
			alarm_start_relative(&pmic_wdt->wdt_timer,
					     ktime_set(SPRD_PMIC_WDT_LOG_DELAY_S, 0));
		return;
	}

	ret = sprd_pmic_wdt_send(pmic_wdt);
	pmic_wdt->attempts++;
	if (!ret) {
		dev_info(dev, "sent \"%s\" to the PM firmware (attempt %u)\n",
			 cmd, pmic_wdt->attempts);
		pmic_wdt->stage = SPRD_PMIC_WDT_LOGGING;
		alarm_start_relative(&pmic_wdt->wdt_timer,
				     ktime_set(SPRD_PMIC_WDT_LOG_DELAY_S, 0));
		return;
	}

	uptime_s = ktime_divns(ktime_get_boottime(), NSEC_PER_SEC);
	if (uptime_s < SPRD_PMIC_WDT_RETRY_UNTIL_S) {
		dev_warn_ratelimited(dev, "attempt %u to send \"%s\" failed: %d, retrying in %d s\n",
				     pmic_wdt->attempts, cmd, ret,
				     SPRD_PMIC_WDT_RETRY_S);
		alarm_start_relative(&pmic_wdt->wdt_timer,
				     ktime_set(SPRD_PMIC_WDT_RETRY_S, 0));
		return;
	}

	dev_crit(dev, "\"%s\" not sent after %u attempts (%lld s): %d, the PM firmware does not own the PMIC watchdog\n",
		 cmd, pmic_wdt->attempts, uptime_s, ret);
	sprd_pmic_wdt_log_regs(pmic_wdt, "not sent");
}

static bool sprd_pimc_wdt_en(void)
{
	struct device_node *cmdline_node;
	const char *cmd_line, *wdten_name_p;
	char wdten_value[SPRD_PMIC_WDTEN_MAGIC_LEN_MAX] = "NULL";
	int ret;

	cmdline_node = of_find_node_by_path("/chosen");
	ret = of_property_read_string(cmdline_node, "bootargs", &cmd_line);

	if (ret) {
		pr_err("sprd_pmic_wdt can't not parse bootargs property\n");
		return false;
	}

	wdten_name_p = strstr(cmd_line, "androidboot.wdten=");
	if (!wdten_name_p) {
		pr_err("sprd_pmic_wdt can't find androidboot.wdten\n");
		return false;
	}

	sscanf(wdten_name_p, "androidboot.wdten=%8s", wdten_value);
	if (strncmp(wdten_value, SPRD_PMIC_WDTEN_MAGIC, strlen(SPRD_PMIC_WDTEN_MAGIC)))
		return false;

	return true;
}


static const struct of_device_id sprd_pmic_wdt_of_match[] = {
	{.compatible = "sprd,sc2723t-wdt",},
	{.compatible = "sprd,sc2731-wdt",},
	{.compatible = "sprd,sc2730-wdt",},
	{.compatible = "sprd,sc2721-wdt",},
	{.compatible = "sprd,sc2720-wdt",},
	{.compatible = "sprd,ump9620-wdt",},
	{}
};

static int sprd_pmic_wdt_probe(struct platform_device *pdev)
{
	int ret;
	struct device_node *node = pdev->dev.of_node;
	struct sprd_pmic_wdt *pmic_wdt;
	ktime_t now, add;
	struct sched_param param = { .sched_priority = 1 };

	pmic_wdt = devm_kzalloc(&pdev->dev, sizeof(*pmic_wdt), GFP_KERNEL);
	if (!pmic_wdt)
		return -ENOMEM;

	pmic_wdt->regmap = dev_get_regmap(pdev->dev.parent, NULL);
	if (!pmic_wdt->regmap) {
		dev_err(&pdev->dev, "sprd pmic wdt probe failed!\n");
		return -EINVAL;
	}

	ret = of_property_read_u32(node, "reg", &pmic_wdt->base);
	if (ret) {
		dev_err(&pdev->dev, "failed to get pmic wdt base address\n");
		return ret;
	}

	pmic_wdt->dev = &pdev->dev;
	pmic_wdt->wdten = sprd_pimc_wdt_en();
	platform_set_drvdata(pdev, pmic_wdt);
	sprd_pmic_wdt_log_regs(pmic_wdt, "probe");
	device_init_wakeup(pmic_wdt->dev, true);

	kthread_init_worker(&pmic_wdt->wdt_kworker);
	kthread_init_work(&pmic_wdt->wdt_kwork, sprd_pimc_wdt_work);
	pmic_wdt->wdt_thread = kthread_run(kthread_worker_fn, &pmic_wdt->wdt_kworker,
					   "pmic_wdt_worker");
	if (IS_ERR(pmic_wdt->wdt_thread)) {
		ret = PTR_ERR(pmic_wdt->wdt_thread);
		dev_err(&pdev->dev, "failed to run pmic_wdt_thread: %d\n", ret);
		device_init_wakeup(pmic_wdt->dev, false);
		return ret;
	}
	sched_setscheduler(pmic_wdt->wdt_thread, SCHED_FIFO, &param);

	if (first_attempt_s != SPRD_PMIC_WDT_CHECKTIME)
		dev_info(&pdev->dev, "first hand-over attempt in %u s\n",
			 first_attempt_s);

	/* Armed last: the alarm queues work on the worker set up above. */
	alarm_init(&pmic_wdt->wdt_timer, ALARM_BOOTTIME, sprd_pimc_wdt_init_by_alarm);
	now = ktime_get_boottime();
	add = ktime_set(first_attempt_s, 0);
	alarm_start(&pmic_wdt->wdt_timer, ktime_add(now, add));

	return ret;
}

static void sprd_pmic_wdt_stop(struct sprd_pmic_wdt *pmic_wdt)
{
	WRITE_ONCE(pmic_wdt->stopping, true);
	/* Work already past the stopping check may re-arm the alarm once. */
	kthread_cancel_work_sync(&pmic_wdt->wdt_kwork);
	alarm_cancel(&pmic_wdt->wdt_timer);
	kthread_flush_worker(&pmic_wdt->wdt_kworker);
	kthread_stop(pmic_wdt->wdt_thread);
}

static int sprd_pmic_wdt_remove(struct platform_device *pdev)
{
	struct sprd_pmic_wdt *pmic_wdt = platform_get_drvdata(pdev);

	sprd_pmic_wdt_stop(pmic_wdt);
	device_init_wakeup(pmic_wdt->dev, false);

	return 0;
}

static void sprd_pmic_wdt_shutdown(struct platform_device *pdev)
{
	sprd_pmic_wdt_stop(platform_get_drvdata(pdev));
}

static struct platform_driver sprd_pmic_wdt_driver = {
	.probe = sprd_pmic_wdt_probe,
	.remove = sprd_pmic_wdt_remove,
	.shutdown = sprd_pmic_wdt_shutdown,
	.driver = {
		.name = "sprd-pmic-wdt",
		.of_match_table = sprd_pmic_wdt_of_match,
	},
};
module_platform_driver(sprd_pmic_wdt_driver);

MODULE_AUTHOR("Ling Xu <ling_ling.xu@unisoc.com>");
MODULE_DESCRIPTION("Spreadtrum PMIC Watchdog Timer Controller Driver");
MODULE_LICENSE("GPL v2");
