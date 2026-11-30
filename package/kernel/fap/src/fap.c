// SPDX-License-Identifier: GPL-2.0
/*
 * fap - BCM63268 FAP (Forwarding Assist Processor) hardware flow offload for OpenWrt.
 *
 * Boots both FAP cores with Broadcom's fap4ke_image.bin (plus a few RAM patches: OpenWrt's DSA
 * switch tags, padding, the rx interrupt of the third DMA pair), hands them the switch's
 * CPU-bound traffic - frames from the WAN port to FAP0, all others to FAP1 - and plugs into the
 * kernel's standard flowtable hardware offload (fw4 "flow_offloading_hw"): every IPv4 TCP/UDP
 * connection the kernel offloads becomes a FAP flow that is forwarded, NATed and checksummed
 * entirely by the FAP. Everything else is handed to Linux (zero-copy). Flows to and from
 * Wi-Fi get the same rewrite, by the FAP on the way to the radio and by the host on the way
 * from it.
 *
 * Written from reverse-engineering notes; no Broadcom code.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/io.h>
#include <linux/delay.h>
#include <linux/firmware.h>
#include <linux/gfp.h>
#include <linux/timer.h>
#include <linux/slab.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/skbuff.h>
#include <linux/interrupt.h>
#include <linux/of.h>
#include <linux/of_irq.h>
#include <linux/irqdomain.h>
#include <linux/dma-mapping.h>
#include <linux/rtnetlink.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/hashtable.h>
#include <linux/prefetch.h>
#include <linux/bitmap.h>
#include <linux/workqueue.h>
#include <linux/if_vlan.h>
#include <linux/if_pppox.h>
#include <linux/netfilter.h>
#include <linux/jhash.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <net/ip.h>
#include <net/checksum.h>
#include <net/netfilter/nf_flow_table.h>
#include <net/flow_offload.h>
#include <net/dsa.h>
#include <linux/of_net.h>
#include <linux/phylink.h>
#include <linux/version.h>

/* 5.15 (OpenWrt 23.05) and 6.12 (25.12) */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0)
#define CPU_CONDUIT(dp)	((dp)->cpu_dp->conduit)
#else
#define CPU_CONDUIT(dp)	((dp)->cpu_dp->master)
#endif
/* 6.x DSA runs CPU/DSA fixed links through phylink, which honours "pause;" in the
 * device tree; 5.15 forced them up with pause off, so fap.ko switched it on itself */
#define CASCADE_PAUSE_BY_DRIVER	(LINUX_VERSION_CODE < KERNEL_VERSION(6, 0, 0))
#include <asm/cacheflush.h>
#include <asm/addrspace.h>

#define FW_NAME         "fap4ke_image.bin"
#define BLK_ORDER       7                       /* 512 KiB, naturally aligned */
#define BLK_SIZE        (PAGE_SIZE << BLK_ORDER)
#define OFF_PRINTBUF    0x1d700
#define OFF_SDRAM       0x1df00
#define FAP_ENTRY       0x9fc09f74
#define GSO_SIZE        0x100000
#define TM_SIZE         0x53580

/* per-FAP hardware */
static const u32 fap_reg_phys[2] = { 0x10c01000, 0x10e01000 };
static const u32 fap_psm_phys[2] = { 0x10820000, 0x10a20000 };
static const u32 fap_qsm_phys[2] = { 0x10c04000, 0x10e04000 };
static const u32 fap_clk_en[2]   = { 0x80, 0x100 };
static const u32 fap_soft_rst[2] = { 0x2000, 0x10000 };

#define PERF_PHYS       0x10000000
#define PERF_CLKCTL     0x04
#define PERF_SOFTRST    0x10
#define PERF_0xAC       0xac
#define MISC_PWR        0x184c                  /* bit 11 = FAP power down */
#define BMIPS_SMISB     0xff400030

/* FAP register block (host view) */
#define F_IRQ_MASK0     0x00
#define F_IRQ_LMASK     0x04                    /* FAP-local irq group 0 mask */
#define F_IRQ_MASK      0x08                    /* host irq enable: 0x10 mailbox, 0x08 DQM */
#define F_IRQ_STATUS    0x0c
#define F_IRQ_MASK2     0x10
#define F_IRQ_CLR       0x14
#define F_TMR0          0x18
#define F_TMR1          0x20
#define F_MBOX_IN       0x28                    /* FAP -> host: hi16 type, lo16 data */
#define F_MBOX_OUT      0x2c                    /* host -> FAP */
#define F_WIN0_MASK     0x6c
#define F_WIN0_VIRT     0x70
#define F_WIN0_PHYS     0x74
#define F_WIN1_MASK     0x78
#define F_WIN1_VIRT     0x7c
#define F_WIN1_PHYS     0x80
#define F_4KE_CTRL      0x8c                    /* bit0 = hold the 4KE */
#define IRQ_MBOX        0x10
#define IRQ_DQM         0x08

/* DQM */
#define DQM_IRQ_MASK    0x814
#define DQM_IRQ_STAT    0x818                   /* latched, W1C */
#define DQM_IRQ_MODE    0x81c
#define DQM_AVAIL       0x820
#define DQM_CFG(q, w)   (0xa00 + (q) * 0x10 + (w) * 4)
#define DQM_FREE(q)     (0xa0c + (q) * 0x10)
#define DQM_DATA(q, w)  (0xc00 + (q) * 0x10 + (w) * 4)
#define Q_RX_LO         9
#define Q_RX_HI         11
#define Q_FREEBUF       16
#define Q_HOSTIF        30                      /* FAP -> host notifications */
#define Q_CMD           31                      /* host -> FAP commands */
#define IRQ_QMASK       (BIT(Q_RX_LO) | BIT(Q_RX_HI) | BIT(Q_HOSTIF))

/* Ethernet switch DMA + switch */
#define ENETSW_DMA_PHYS 0x1000d800
#define ROBO_PHYS       0x10700000
#define LCHAN           1                       /* firmware-side channel index */
#define RX_IUDMA        (2 * fc->lch)               /* switch DMA channel pair = lch */
#define TX_IUDMA        (2 * fc->lch + 1)
#define TX_BDS          64
#define RXBUF_SIZE      0x900
#define RXBUF_DATA      0xf0

/* shared SDRAM area */
#define SD(o)           (*(volatile u32 *)(fc->blk_unc + OFF_SDRAM + (o)))
#define SD_STATUS       0x10
#define FLOW_BASE(i)    (0x98 + (i) * 0x50)
#define FLOW_HITS(i)    (0xa098 + (i) * 8)
#define FLOW_BYTES(i)   (0xa09c + (i) * 8)

/* flows: 512 indices per FAP; real capacity is set by flow memory (~330, like stock) */
#define EVICT_IDLE      (5 * HZ)                /* a flow this long without a packet may go */
#define FAPF_MAX        512
#define ST_SIZE         0x60    /* per-flow state = hash node + copy of the 0x50 flow struct */

/* ------------------------------------------------------------------ parameters */
static int fap;
module_param(fap, int, 0444);
MODULE_PARM_DESC(fap, "one core: which FAP (0 or 1)");
/* the switch DMA has 4 channel pairs; Linux (bcm6368-enetsw) keeps pair 0 */
static int lch = 1;
module_param(lch, int, 0444);
MODULE_PARM_DESC(lch, "one core: its switch DMA channel pair (1 or 2)");
static char *ifname = "eth0";
module_param(ifname, charp, 0444);
static int rx_bds = 128;
module_param(rx_bds, int, 0444);
MODULE_PARM_DESC(rx_bds, "rx ring descriptors / buffers");
static int copybreak = 256;
module_param(copybreak, int, 0644);
MODULE_PARM_DESC(copybreak, "frames to Linux shorter than this are copied, longer ones zero-copy");
static int txthr = 48;
module_param(txthr, int, 0444);
MODULE_PARM_DESC(txthr, "FAP tx queue drop thresholds");
static int iqprio = 1;
module_param(iqprio, int, 0444);
static int wd_timeout = 5;
module_param(wd_timeout, int, 0644);
MODULE_PARM_DESC(wd_timeout, "seconds without FAP keepalive before falling back to Linux (0 = off)");
static int debug;
module_param(debug, int, 0644);
MODULE_PARM_DESC(debug, "1 = print the FAP firmware log at warning level");
static int promote = 64;
module_param(promote, int, 0644);
MODULE_PARM_DESC(promote, "move flows with at least this many packets per 0.5 s into DSPRAM (0 = off)");
static int stmask = 7;
module_param(stmask, int, 0644);
MODULE_PARM_DESC(stmask, "memories new flow state may use: bit0 DSPRAM, bit1 PSM, bit2 QSM (default 7)");
static int rxq = 0xf;
module_param(rxq, int, 0444);
MODULE_PARM_DESC(rxq, "one core: switch CPU queues steered to the FAP (bit mask, queues 0-3)");
static int cores = 2;
module_param(cores, int, 0444);
MODULE_PARM_DESC(cores, "2 = FAP0 for frames from the WAN port, FAP1 for the rest; 1 = one FAP (fap, lch, rxq)");
static char *wanif = "wan";
module_param(wanif, charp, 0444);
MODULE_PARM_DESC(wanif, "two cores: the netdev of the WAN port");
static int wlan = 1;
module_param(wlan, int, 0644);
MODULE_PARM_DESC(wlan, "offload routed flows towards Wi-Fi (0 = off; read when a flow is installed)");

/* ------------------------------------------------------------------ state */
struct ft_ent;
struct dm_region {
	u32 fap_base, size;
	void __iomem *host;
	unsigned long *map;
	unsigned int units, used;
};

/* one FAP core: its own firmware copy, memories, switch DMA pair, irq and flow table */
struct fap_core {
	int id, lch;                    /* FAP 0 / 1, switch DMA channel pair */
	u32 rxq;                        /* switch CPU queues steered to this core */
	void __iomem *regs, *psm, *qsm;
	unsigned long blk;
	u32 blk_unc;
	void *gso_buf, *tm_buf;
	struct timer_list wd_timer;
	bool timer_on, booted, dead, irq_on, steering, keep_bufs;
	int irq, canary_bad;
	bool cmd_stuck;			/* command queue stayed full: wd_fn falls back */
	struct net_device *napi_dev;    /* NAPI needs a netdev; a dummy one */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 10, 0)
	struct net_device napi_dev_s;
#endif
	struct napi_struct napi;
	void **rxbufs;
	void *sentinel;
	u32 rx_ring, tx_ring;
	u32 q_depth[32];
	u32 ret_buf[64];
	int ret_n;
	u32 keepalive;
	unsigned long ka_last;
	unsigned long st_mbox, st_irqs, st_rx, st_rx_zc, st_rx_cp, st_rx_drop, st_hostif, st_drain;
	const char *fail_reason;
	spinlock_t irqmask_lock, cmd_lock, mbox_lock, hostif_lock;
	char text[0x801];
	struct ft_ent *ft_tab;          /* FAPF_MAX */
	u16 ft_free[FAPF_MAX];
	int ft_nfree;
	struct dm_region dm[4];
};
static struct fap_core core[2];
static int ncores;
#define for_each_core(fc)       for (fc = core; fc < core + ncores; fc++)
static int wan_port = -1;       /* two cores: frames entering by this switch port go to core 0 */

/* the core a switch port feeds; with one of two cores dead, the other has everything */
static struct fap_core *core_of(int iport)
{
	struct fap_core *fc = &core[ncores > 1 && iport != wan_port];

	return fc->dead && ncores > 1 ? &core[fc == core] : fc;
}

static bool all_dead(void)
{
	struct fap_core *fc;

	for_each_core(fc)
		if (!fc->dead)
			return false;
	return true;
}
static void __iomem *perf, *dma;
static struct device *dma_dev;
static struct net_device *ndev;
static bool path_on;

static inline u32 fr(struct fap_core *fc, u32 o)          { return __raw_readl(fc->regs + o); }
static inline void fw(struct fap_core *fc, u32 o, u32 v)  { __raw_writel(v, fc->regs + o); }

static void irqmask_update(struct fap_core *fc, u32 clear, u32 set)
{
	unsigned long fl;

	spin_lock_irqsave(&fc->irqmask_lock, fl);
	fw(fc, F_IRQ_MASK, (fr(fc, F_IRQ_MASK) & ~clear) | set);
	spin_unlock_irqrestore(&fc->irqmask_lock, fl);
}

/* ------------------------------------------------------------------ host -> FAP commands */

/* DQM queue 31; process context only (may sleep while the queue is full) */
static int fap_cmd(struct fap_core *fc, u32 cmd, u32 w1, u32 w2, u32 w3)
{
	unsigned long fl;
	int t;

	for (t = 0; t < 2000; t++) {
		if (fc->dead)
			return -EIO;
		spin_lock_irqsave(&fc->cmd_lock, fl);
		if (__raw_readl(fc->regs + DQM_FREE(Q_CMD)) & 0x3fff) {
			__raw_writel(cmd, fc->regs + DQM_DATA(Q_CMD, 0));
			__raw_writel(w1, fc->regs + DQM_DATA(Q_CMD, 1));
			__raw_writel(w2, fc->regs + DQM_DATA(Q_CMD, 2));
			__raw_writel(w3, fc->regs + DQM_DATA(Q_CMD, 3));  /* last word pushes */
			spin_unlock_irqrestore(&fc->cmd_lock, fl);
			return 0;
		}
		spin_unlock_irqrestore(&fc->cmd_lock, fl);
		if (t < 20)
			udelay(5);
		else
			usleep_range(100, 200);
	}
	WRITE_ONCE(fc->cmd_stuck, true);
	return -EBUSY;
}

static inline u32 q_used(struct fap_core *fc, int q)
{
	return fc->q_depth[q] - (__raw_readl(fc->regs + DQM_FREE(q)) & 0x3fff);
}

/* ------------------------------------------------------------------ mailbox (FAP -> host) */

static void fap_print(struct fap_core *fc, u32 len)
{
	u32 n = min_t(u32, (len + 2) & 0xfffe, 0x800);

	memcpy(fc->text, (void *)(fc->blk_unc + OFF_PRINTBUF), n);
	fc->text[n] = 0;
	n = strnlen(fc->text, n);
	while (n && (fc->text[n - 1] == '\n' || fc->text[n - 1] == '\r'))
		fc->text[--n] = 0;
	if (debug)
		pr_warn("FAP%d> %s\n", fc->id, fc->text);
	else
		pr_info("FAP%d> %s\n", fc->id, fc->text);
}

/* the FAP stalls until each message is acknowledged: keep this fast */
static void mbox_service(struct fap_core *fc)
{
	unsigned long fl;
	int n = 0;

	spin_lock_irqsave(&fc->mbox_lock, fl);
	while ((fr(fc, F_IRQ_STATUS) & IRQ_MBOX) && n++ < 16) {
		u32 m = fr(fc, F_MBOX_IN), type = m >> 16, data = m & 0xffff;

		fc->st_mbox++;
		fw(fc, F_IRQ_CLR, 4);
		switch (type) {
		case 2 ... 7:                           /* printk at level type-4 */
			fap_print(fc, data);
			fw(fc, F_MBOX_OUT, data);
			break;
		case 8:                                 /* keepalive */
			fc->ka_last = jiffies;
			if (data == (fc->keepalive & 0xffff)) {
				fc->keepalive++;
				fw(fc, F_MBOX_OUT, data);
			} else {
				fc->keepalive = data + 1;
				fw(fc, F_MBOX_OUT, data | 0x10000);
			}
			break;
		case 9:                                 /* 32-bit word, upper half */
		case 10:                                /* lower half */
			fw(fc, F_MBOX_OUT, data);
			break;
		default:                                /* 0/1 log codes, 0xc0 debug (C0FFEE) */
			break;
		}
	}
	spin_unlock_irqrestore(&fc->mbox_lock, fl);
}

/* ------------------------------------------------------------------ flows */
enum { FT_FREE, FT_ACTIVE, FT_DYING, FT_MOVING };
struct ft_ent {
	struct hlist_node node;
	struct fap_core *fc;
	unsigned long cookie;
	u32 st_h, cmd_h;                /* fapDm handles: region << 29 | offset */
	u16 cmd_len;
	u8 rx_l2, encap;                /* encap: bit0 PPPoE in, bit1 PPPoE out, bits 4-7 vlans out */
	u8 state, proto, snat, oport;
	u8 iport;                       /* internal switch port the flow enters by (FAP key) */
	u8 cmd_shared;                  /* moved away: the new idx owns the command list */
	u8 wl;                          /* 0 = switch port, n = Wi-Fi netdev slot n - 1 */
	u32 gen;                        /* the flowtable (flow block) that installed it */
	u16 sport, dport, nport;
	u32 sip, dip, nip;
	u32 hits, bytes;                /* raw FAP counters at the last stats read */
	u32 c_hits, c_bytes;            /* counted on a previous idx, not reported yet */
	u32 samp, bsamp;                /* raw hits / bytes at the last 0.5 s scan */
	int iif, oif;                   /* ingress / egress ifindex (names for /proc and LuCI) */
	unsigned long lastused, dying_since;
};
static DEFINE_HASHTABLE(ft_hash, 8);
static DEFINE_SPINLOCK(ft_lock);
static DEFINE_MUTEX(ft_mutex);   /* REPLACE/DESTROY come from different workqueues */
static unsigned long st_add, st_rej, st_rej_l2, st_full, st_del, st_freed, st_stuck, st_evict;
static unsigned long st_promo, st_demo;
static int rej_if[2];                   /* in / out of the last flow we turned down */
static u64 fwd_bytes[2], fwd_pkts[2];   /* [0] down (dnat), [1] up (snat): exact, from the scan */
static void ft_account(struct fap_core *fc, int i, struct ft_ent *e, u32 *hits);
static int ft_binds;
static int ft = 1;

/* One flow block per flowtable. A firewall reload binds the new table before it unbinds the
 * old one, and the old table's flows never get a DESTROY (its callbacks are gone by the time
 * it is emptied): when a block loses its last device, ft_flush_fn takes every flow it
 * installed out of the FAP. gen names a block; a pointer could be reused. */
#define FT_BLOCKS       4
static struct { struct flow_block *b; u32 gen; int n; } ft_blk[FT_BLOCKS];
static u32 ft_gen;

/* caller holds ft_lock */
static bool ft_gen_live(u32 gen)
{
	int i;

	for (i = 0; i < FT_BLOCKS; i++)
		if (ft_blk[i].n && ft_blk[i].gen == gen)
			return true;
	return false;
}

static void ft_init_tables(struct fap_core *fc)
{
	int i;

	for (i = 0; i < FAPF_MAX; i++) {
		fc->ft_tab[i].state = FT_FREE;
		fc->ft_free[i] = FAPF_MAX - 1 - i;          /* pop order 0, 1, 2 ... */
	}
	fc->ft_nfree = FAPF_MAX;
}

/* caller holds ft_lock */
static struct ft_ent *ft_lookup(unsigned long cookie)
{
	struct ft_ent *e;

	hash_for_each_possible(ft_hash, e, node, cookie)
		if (e->state == FT_ACTIVE && e->cookie == cookie)
			return e;
	return NULL;
}

/* ---- flow memory: the four fapDm regions, used in stock's order of preference ----------
 * 0 DSPRAM (FAP 0x80001580, 0xa80, not host-visible: state only, the FAP fills it on activate)
 * 1 PSM    (FAP 0x80007b9c = PSM+0x5b9c, 0x464)
 * 2 QSM    (FAP 0xe0008284 = QSM+0x4284, 0xb8fc)
 * 3 HP     (FAP 0xe0013b80 = QSM+0xfb80, 0x480)
 * The state buffer is the hash node the FAP walks on EVERY packet: DSPRAM (single cycle) first. */
#define DM_UNIT 8
static const struct { u32 fap_base, size; } dm_def[4] = {
	{ 0x80001580, 0xa80 }, { 0x80007b9c, 0x460 }, { 0xe0008284, 0xb8f8 }, { 0xe0013b80, 0x480 },
};
static const u8 dm_order_state[] = { 0, 1, 2 };
static const u8 dm_order_cmd[] = { 2, 3, 1 };

static int dm_init(struct fap_core *fc)
{
	int r;

	fc->dm[1].host = fc->psm + 0x5b9c;
	fc->dm[2].host = fc->qsm + 0x4284;
	fc->dm[3].host = fc->qsm + 0xfb80;
	for (r = 0; r < ARRAY_SIZE(fc->dm); r++) {
		fc->dm[r].fap_base = dm_def[r].fap_base;
		fc->dm[r].size = dm_def[r].size;
		fc->dm[r].units = fc->dm[r].size / DM_UNIT;
		fc->dm[r].used = 0;
		fc->dm[r].map = bitmap_zalloc(fc->dm[r].units, GFP_KERNEL);
		if (!fc->dm[r].map)
			return -ENOMEM;
	}
	return 0;
}

static void dm_exit(struct fap_core *fc)
{
	int r;

	for (r = 0; r < ARRAY_SIZE(fc->dm); r++) {
		bitmap_free(fc->dm[r].map);
		fc->dm[r].map = NULL;
	}
}

/* caller holds ft_lock */
static int dm_alloc(struct fap_core *fc, u32 size, const u8 *order, int n, u32 *handle)
{
	unsigned int need = DIV_ROUND_UP(size, DM_UNIT), pos;
	int i;

	for (i = 0; i < n; i++) {
		struct dm_region *r = &fc->dm[order[i]];

		pos = bitmap_find_next_zero_area(r->map, r->units, 0, need, 0);
		if (pos >= r->units)
			continue;
		bitmap_set(r->map, pos, need);
		r->used += need;
		*handle = ((u32)order[i] << 29) | (pos * DM_UNIT);
		return 0;
	}
	return -ENOSPC;
}

static void dm_free(struct fap_core *fc, u32 handle, u32 size)
{
	struct dm_region *r = &fc->dm[handle >> 29];
	unsigned int need = DIV_ROUND_UP(size, DM_UNIT);

	bitmap_clear(r->map, (handle & 0xffff) / DM_UNIT, need);
	r->used -= need;
}

static inline u32 dm_fap_addr(struct fap_core *fc, u32 h)
{
	return fc->dm[h >> 29].fap_base + (h & 0xffff);
}

/* ---- L3 offset of frames from the switch, measured on the miss path ----------------------
 * l3_off[internal switch source port][vlans][pppoe]: same walk as the firmware's L2 parser.
 * The source port is the low nibble of the 8874 tag. Plain frames from the external BCM53125
 * (internal port 6) are 28 bytes: DA SA | 8874 tag (6) | 8100 0000 | 0000 04xx (untyped
 * ext-switch tag) | 0800; from a port of the internal switch itself (the WAN jack, port 3)
 * they are 20: DA SA | 8874 tag | 0800, or 24 with the port's own default VLAN tag. */
#define IPORTS 8
static u8 l3_off[IPORTS][3][2] = { [6] = { { 28 } } };
static u16 seen_vid[IPORTS] = { [0 ... IPORTS - 1] = 0xffff };
/* a layout only replaces a learned one after it was seen this many frames in a row: one odd
 * frame must never re-cut every flow created after it */
#define L3_SET_FRAMES   4
#define L3_CHANGE_FRAMES 256
static u8 l3_cand[IPORTS][3][2];
static u16 l3_cnt[IPORTS][3][2];
static unsigned long st_l3chg, st_l3odd;

static void __iomem *robo;

/* the internal switch's default VLAN of a port (b53 VLAN page 0x34, DEF_TAG 0x10 + 2 * port):
 * frames from that port can reach the CPU carrying it; Linux does not see it as a VLAN */
static u16 port_pvid(u32 port)
{
	return __raw_readw(robo + 0x3400 + 0x10 + 2 * port) & 0xfff;
}

static void l2_learn(const u8 *f, u32 len)
{
	u32 p = 12, nv = 0, pppoe = 0, sp;
	u16 et;

	if (len < 64)
		return;
	et = (f[p] << 8) | f[p + 1];
	if (et != 0x8874)
		return;                                 /* no switch tag: source unknown */
	sp = f[p + 5] & 0xf;
	if (sp >= IPORTS)
		return;
	p += 6;
	for (;;) {
		et = (f[p] << 8) | f[p + 1];
		if (et == 0x8100 || et == 0x88a8) {
			u16 vid = (f[p + 2] << 8 | f[p + 3]) & 0xfff;

			if (p == 18)
				seen_vid[sp] = vid;
			if (vid && !(p == 18 && vid == port_pvid(sp)))
				nv++;                   /* real VLAN (not 0, not the port's own) */
		} else if (et != 0x0000) {
			break;                          /* 0000 = untyped ext-switch tag */
		}
		p += 4;
		if (p > 40 || nv > 2)
			return;
	}
	if (et == 0x8864) {
		if (((f[p + 8] << 8) | f[p + 9]) != 0x0021)
			return;                         /* not IPv4 over PPP */
		pppoe = 1;
		p += 10;
	} else if (et == 0x0800) {
		p += 2;
	} else {
		return;
	}
	if ((f[p] >> 4) != 4)
		return;
	{
		u8 cur = l3_off[sp][nv][pppoe];

		if (p == cur) {
			l3_cnt[sp][nv][pppoe] = 0;
			return;
		}
		if (cur)
			st_l3odd++;
		if (l3_cand[sp][nv][pppoe] != p) {
			l3_cand[sp][nv][pppoe] = p;
			l3_cnt[sp][nv][pppoe] = 0;
		}
		if (++l3_cnt[sp][nv][pppoe] < (cur ? L3_CHANGE_FRAMES : L3_SET_FRAMES))
			return;
		l3_off[sp][nv][pppoe] = p;
		l3_cnt[sp][nv][pppoe] = 0;
		if (cur) {
			st_l3chg++;
			pr_info_ratelimited("fap: port %u ingress L3 offset %u -> %u (vlans %u pppoe %u)\n",
					    sp, cur, p, nv, pppoe);
		}
	}
}

static u16 fap_fold(u32 s)
{
	while (s >> 16)
		s = (s & 0xffff) + (s >> 16);
	return s;
}

static int put_cmd(u8 *c, int n, u8 op, u16 off, u8 len, const u8 *data)
{
	c[n] = op;
	c[n + 1] = off >> 8;
	c[n + 2] = off;
	c[n + 3] = len;
	n += 4;
	if (data) {
		memcpy(c + n, data, len);
		n += (len + 3) & ~3;
	}
	return n;
}

/* Write + activate FAP flow idx. Match (sip,dip,sport,dport,proto) arriving on internal switch
 * port e->iport (6 = the external switch; VLAN/PPPoE layers are skipped by the firmware parser
 * and are not part of the key), routed (TTL-1), rewrite src (snat) or dst IP/port to nip/nport. hdr = egress L2 up to (not
 * including) the PPPoE length field / the IP header; with PPPoE the FAP inserts "IP length + 2"
 * (iopDma InsertLength, op 6) and we append PPP protocol 0x0021. Host byte order. */
static int fap_flow_write(struct fap_core *fc, int idx, struct ft_ent *e, const u8 *hdr,
			  int hlen, bool pppoe_out, u32 mtu)
{
	static const u8 ppp_ip[2] = { 0x00, 0x21 };
	u8 cmd[112] = { 0 }, ipb[4], pb[2];
	u32 base = FLOW_BASE(idx), i, ipd, l4d, sum, oip, oport;
	u8 st_order[3];
	int on;
	int n = 0, tx_l2 = hlen + (pppoe_out ? 4 : 0), rx_l2 = e->rx_l2;
	struct dm_region *r;
	unsigned long fl;
	int ret;

	oip = e->snat ? e->sip : e->dip;
	oport = e->snat ? e->sport : e->dport;
	/* offsets are INPUT-frame coordinates, ascending (stock addL2/addL3Commands) */
	n = put_cmd(cmd, n, 1, 0, hlen, hdr);                   /* INSERT egress L2 */
	if (pppoe_out) {
		cmd[n] = 6; cmd[n + 3] = 2; cmd[n + 5] = 2;     /* INSERT_LENGTH: IP len + 2 */
		n += 8;
		n = put_cmd(cmd, n, 1, 0, 2, ppp_ip);           /* PPP protocol IPv4 */
	}
	n = put_cmd(cmd, n, 3, 0, rx_l2, NULL);                 /* DELETE ingress L2 */
	if (e->nip != oip) {
		ipb[0] = e->nip >> 24; ipb[1] = e->nip >> 16; ipb[2] = e->nip >> 8; ipb[3] = e->nip;
		n = put_cmd(cmd, n, 2, rx_l2 + (e->snat ? 12 : 16), 4, ipb);
	}
	if (e->nport != oport) {
		pb[0] = e->nport >> 8; pb[1] = e->nport;
		n = put_cmd(cmd, n, 2, rx_l2 + 20 + (e->snat ? 0 : 2), 2, pb);
	}
	n += 4;                                                 /* END (zero word) */

	/* RFC1624 incremental checksum deltas; the IP one includes TTL-1 */
	sum = (oip >> 16) + (oip & 0xffff) + ((~e->nip >> 16) & 0xffff) + (~e->nip & 0xffff);
	ipd = fap_fold(sum + 0x0100);
	l4d = fap_fold(sum + oport + (~e->nport & 0xffff));

	{
		int m = READ_ONCE(stmask);

		on = 0;
		for (i = 0; i < ARRAY_SIZE(dm_order_state); i++)
			if (m & BIT(dm_order_state[i]))
				st_order[on++] = dm_order_state[i];
		if (!on)
			st_order[on++] = 2;
	}
	spin_lock_irqsave(&ft_lock, fl);
	ret = dm_alloc(fc, ST_SIZE, st_order, on, &e->st_h);
	if (!ret) {
		ret = dm_alloc(fc, n, dm_order_cmd, ARRAY_SIZE(dm_order_cmd), &e->cmd_h);
		if (ret)
			dm_free(fc, e->st_h, ST_SIZE);
	}
	spin_unlock_irqrestore(&ft_lock, fl);
	if (ret)
		return ret;
	e->cmd_len = n;

	r = &fc->dm[e->cmd_h >> 29];
	for (i = 0; i < n; i += 4)
		__raw_writel(*(u32 *)(cmd + i), r->host + (e->cmd_h & 0xffff) + i);
	SD((idx + 0x6890) * 4 + 8) = e->st_h;                   /* the FAP fills the state */
	SD((idx + 0x664c) * 4 + 4) = e->cmd_h;
	for (i = 0; i < 0x50; i += 4)
		SD(base + i) = 0;
	SD(base + 0x00) = ((u32)e->iport << 16) | e->proto;    /* rx port, proto */
	if (e->wl) {
		SD(base + 0x04) = 5u << 24;                     /* dphy WLAN: back to the host */
		SD(base + 0x18) = (u32)(e->wl - 1) << 24;       /* -> metadata byte 3 */
	}
	SD(base + 0x08) = (u32)(rx_l2 - tx_l2);                 /* signed: < 0 grows the header */
	SD(base + 0x0c) = mtu << 16;
	SD(base + 0x10) = iqprio;                               /* IQ prio: no congestion drop */
	SD(base + 0x1c) = dm_fap_addr(fc, e->cmd_h);
	SD(base + 0x20) = 0x80000000;                           /* routed */
	SD(base + 0x24) = e->sip;
	SD(base + 0x28) = e->dip;
	SD(base + 0x2c) = ((u32)e->sport << 16) | e->dport;
	SD(base + 0x34) = (ipd << 16) | l4d;
	SD(FLOW_HITS(idx)) = 0;                                 /* the FAP zeroes them too, later */
	SD(FLOW_BYTES(idx)) = 0;
	wmb();
	ret = fap_cmd(fc, 0, idx, 0, 0);                            /* activate */
	if (ret) {
		spin_lock_irqsave(&ft_lock, fl);
		dm_free(fc, e->st_h, ST_SIZE);
		dm_free(fc, e->cmd_h, e->cmd_len);
		spin_unlock_irqrestore(&ft_lock, fl);
	}
	return ret;
}

static void ft_mangle_eth(const struct flow_action_entry *a, u8 *da, u8 *sa, int *have)
{
	u32 v = a->mangle.val;
	u16 v16;

	/* decode exactly what nf_flow_table_offload.c flow_offload_eth_{src,dst} produce */
	switch (a->mangle.offset) {
	case 0:
		memcpy(da, &v, 4);
		*have |= 1;
		break;
	case 4:
		if (a->mangle.mask == 0xffff0000) {     /* dst bytes 4..5, low half */
			v16 = v;
			memcpy(da + 4, &v16, 2);
			*have |= 2;
		} else {                                /* src bytes 0..1, high half */
			v16 = v >> 16;
			memcpy(sa, &v16, 2);
			*have |= 4;
		}
		break;
	case 8:
		memcpy(sa + 2, &v, 4);
		*have |= 8;
		break;
	}
}

static struct net_device *ft_eth;

/* Switch ports the FAP can serve: user ports of the internal switch itself (the WAN jack) and
 * user ports of the external BCM53125 cascaded behind one of them (extsw, port 6).
 * *iport = internal switch port the frames pass, *xport = external switch port or -1. */
static int ft_port(struct net_device *dev, int *iport, int *xport)
{
	struct dsa_port *dp, *up;

	if (!dev || !ft_eth)
		return -ENODEV;
	dp = dsa_port_from_netdev(dev);
	if (IS_ERR(dp) || !dp->cpu_dp || !CPU_CONDUIT(dp))
		return -ENODEV;
	if (CPU_CONDUIT(dp) == ft_eth) {
		*iport = dp->index;                     /* port of the internal switch */
		*xport = -1;
	} else {
		up = dsa_port_from_netdev(CPU_CONDUIT(dp));
		if (IS_ERR(up) || !up->cpu_dp || CPU_CONDUIT(up) != ft_eth)
			return -ENODEV;
		*iport = up->index;                     /* behind the cascade port */
		*xport = dp->index;
	}
	if (*iport >= IPORTS || *xport >= 8)
		return -ENODEV;
	return 0;
}

/* ------------------------------------------------------------------ Wi-Fi egress
 * The FAP cannot reach the WLAN DMA, but a flow with dphy 5 still gets the whole NAT/TTL/MAC
 * rewrite in the FAP and comes back on the normal RX queue with type 2 in word 1 [31:28]
 * (stock: bcm_enet -> wl_txchainhandler). The FAP leaves the start where it was and puts
 * the header delta in a metadata word 0xd0 bytes in front of the data: bits 8-14 = |delta|,
 * bit 15 = the frame now starts later, byte 3 = flow byte +0x18 (our Wi-Fi slot).
 * Linux then only runs the radio: no GRO, DSA, routing, netfilter or bridge per packet. */
#define WL_SLOTS        8
#define WL_META         0xd0
static struct net_device __rcu *wl_dev[WL_SLOTS];
static struct nf_hook_ops wl_hook[WL_SLOTS];
static DEFINE_MUTEX(wl_mutex);
static unsigned long st_wl_tx, st_wl_drop, st_wl_flows;

/* ------------------------------------------------------------------ Wi-Fi ingress
 * The FAP only classifies what arrives on its own DMA channel, so a flow that enters by
 * Wi-Fi cannot live in it. Its frames get the same treatment here instead: found at the
 * ingress hook of the Wi-Fi netdev, NAT/TTL/checksums rewritten, the egress header the FAP
 * would insert put in front, and handed straight to eth0 - no bridge, conntrack, firewall,
 * routing or DSA per packet. Mostly the TCP ACKs of downloads, thousands per second. */
#define UP_MAX          512
#define UP_SLOW         (30 * HZ)
struct up_ent {
	struct hlist_node node, cnode;          /* by tuple (RCU readers), by cookie */
	struct rcu_head rcu;
	unsigned long cookie;
	u32 gen, sip, dip, nip;
	u16 sport, dport, nport, mtu;
	u8 proto, snat, hlen, ppp;
	int iif, oif;
	u8 hdr[48];
	unsigned long pkts, bytes, r_pkts, r_bytes, lastused;   /* r_: reported to the flowtable */
	unsigned long slow;                     /* last frame left to Linux */
};
static DEFINE_HASHTABLE(up_hash, 7);
static DEFINE_HASHTABLE(up_chash, 7);
static DEFINE_SPINLOCK(up_lock);
static int up_n;
static unsigned long st_up_flows, st_up_tx, st_up_drop;

static inline u32 up_key(u32 sip, u32 dip, u16 sport, u16 dport)
{
	return jhash_3words(sip, dip, ((u32)sport << 16) | dport, 0);
}

static unsigned int up_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *st)
{
	struct net_device *eth = READ_ONCE(ft_eth);
	struct up_ent *u;
	struct iphdr *ip;
	__be16 *port, np, op;
	__sum16 *sum;
	__be32 na, oa;
	u32 sip, dip, len;
	u16 sp, dp;
	int l4, push;
	u8 *h;

	if (!READ_ONCE(up_n) || skb->protocol != htons(ETH_P_IP) || skb_is_gso(skb) ||
	    !pskb_may_pull(skb, sizeof(*ip) + sizeof(struct udphdr)))
		return NF_ACCEPT;
	ip = ip_hdr(skb);
	if (ip->version != 4 || ip->ihl != 5 || ip_is_fragment(ip) || ip->ttl <= 1)
		return NF_ACCEPT;
	if (ip->protocol == IPPROTO_TCP) {
		struct tcphdr *th;

		if (!pskb_may_pull(skb, sizeof(*ip) + sizeof(*th)))
			return NF_ACCEPT;
		ip = ip_hdr(skb);
		th = (struct tcphdr *)(ip + 1);
		if (th->syn || th->fin || th->rst)
			return NF_ACCEPT;               /* conntrack has to see these */
		l4 = sizeof(*th);
	} else if (ip->protocol == IPPROTO_UDP) {
		l4 = sizeof(struct udphdr);
	} else {
		return NF_ACCEPT;
	}
	len = ntohs(ip->tot_len);
	if (len < sizeof(*ip) + l4 || len > skb->len)
		return NF_ACCEPT;
	port = (__be16 *)(ip + 1);
	sip = ntohl(ip->saddr);
	dip = ntohl(ip->daddr);
	sp = ntohs(port[0]);
	dp = ntohs(port[1]);
	hash_for_each_possible_rcu(up_hash, u, node, up_key(sip, dip, sp, dp))
		if (u->sip == sip && u->dip == dip && u->sport == sp && u->dport == dp &&
		    u->proto == ip->protocol && u->iif == skb->dev->ifindex)
			goto hit;
	return NF_ACCEPT;
hit:
	/* now and then one frame takes the long way: the bridge only knows where a station is
	 * from frames it sees, and would forget it during one long download */
	if (time_after(jiffies, u->slow + UP_SLOW)) {
		u->slow = jiffies;
		return NF_ACCEPT;
	}
	push = u->hlen + (u->ppp ? 4 : 0);
	if (len > u->mtu || !eth || skb_ensure_writable(skb, sizeof(*ip) + l4) ||
	    skb_cow_head(skb, push) || pskb_trim_rcsum(skb, len))
		return NF_ACCEPT;                       /* too big: Linux fragments or says so */

	ip = ip_hdr(skb);
	port = (__be16 *)(ip + 1);
	sum = ip->protocol == IPPROTO_TCP ? &((struct tcphdr *)port)->check :
					    &((struct udphdr *)port)->check;
	if (ip->protocol == IPPROTO_UDP && !*sum)
		sum = NULL;                             /* sent without a checksum */
	na = htonl(u->nip);
	np = htons(u->nport);
	oa = u->snat ? ip->saddr : ip->daddr;
	op = port[!u->snat];
	if (oa != na) {
		csum_replace4(&ip->check, oa, na);
		if (sum)
			inet_proto_csum_replace4(sum, skb, oa, na, true);
		if (u->snat)
			ip->saddr = na;
		else
			ip->daddr = na;
	}
	if (op != np) {
		if (sum)
			inet_proto_csum_replace2(sum, skb, op, np, false);
		port[!u->snat] = np;
	}
	if (sum && ip->protocol == IPPROTO_UDP && !*sum)
		*sum = CSUM_MANGLED_0;
	ip_decrease_ttl(ip);

	h = skb_push(skb, push);
	memcpy(h, u->hdr, u->hlen);
	if (u->ppp) {
		h[u->hlen] = (len + 2) >> 8;            /* PPPoE length, then PPP protocol IPv4 */
		h[u->hlen + 1] = len + 2;
		h[u->hlen + 2] = 0x00;
		h[u->hlen + 3] = 0x21;
	}
	u->pkts++;
	u->bytes += len;
	u->lastused = jiffies;
	/* the switch drops what is shorter than 60 bytes plus its tags, as the DSA taggers know */
	if (skb_put_padto(skb, ETH_ZLEN + u->hlen - ETH_HLEN)) {
		st_up_drop++;
		return NF_STOLEN;
	}
	skb_reset_mac_header(skb);
	skb_clear_tstamp(skb);
	skb->dev = eth;
	if (dev_queue_xmit(skb) == NET_XMIT_SUCCESS)
		st_up_tx++;
	else
		st_up_drop++;
	return NF_STOLEN;
}

/* caller holds up_lock */
static struct up_ent *up_lookup(unsigned long cookie)
{
	struct up_ent *u;

	hash_for_each_possible(up_chash, u, cnode, cookie)
		if (u->cookie == cookie)
			return u;
	return NULL;
}

/* caller holds up_lock */
static void up_del(struct up_ent *u)
{
	hash_del_rcu(&u->node);
	hash_del(&u->cnode);
	up_n--;
	kfree_rcu(u, rcu);
}

/* hooks are gone: no reader left */
static void up_flush(void)
{
	struct hlist_node *tmp;
	struct up_ent *u;
	int b;

	spin_lock_bh(&up_lock);
	hash_for_each_safe(up_chash, b, tmp, u, cnode)
		up_del(u);
	spin_unlock_bh(&up_lock);
}

static int wl_slot(struct net_device *dev)
{
	int i, free = -1;

	mutex_lock(&wl_mutex);
	for (i = 0; i < WL_SLOTS; i++) {
		struct net_device *d = rcu_dereference_protected(wl_dev[i], lockdep_is_held(&wl_mutex));

		if (d == dev)
			goto out;
		if (!d && free < 0)
			free = i;
	}
	i = free;
	if (i >= 0) {
		wl_hook[i] = (struct nf_hook_ops) {
			.hook = up_hook, .pf = NFPROTO_NETDEV, .hooknum = NF_NETDEV_INGRESS,
			.priority = INT_MIN, .dev = dev,        /* before the flowtable's own */
		};
		if (nf_register_net_hook(dev_net(dev), &wl_hook[i])) {
			i = -1;
			goto out;
		}
		dev_hold(dev);
		rcu_assign_pointer(wl_dev[i], dev);
	}
out:
	mutex_unlock(&wl_mutex);
	return i;
}

static void wl_drop_dev(struct net_device *dev)  /* NULL = all */
{
	struct net_device *gone[WL_SLOTS];
	int i, n = 0;

	mutex_lock(&wl_mutex);
	for (i = 0; i < WL_SLOTS; i++) {
		struct net_device *d = rcu_dereference_protected(wl_dev[i], lockdep_is_held(&wl_mutex));

		if (d && (!dev || d == dev)) {
			nf_unregister_net_hook(dev_net(d), &wl_hook[i]);
			RCU_INIT_POINTER(wl_dev[i], NULL);
			gone[n++] = d;
		}
	}
	if (n)
		synchronize_net();              /* no NAPI round still holds the pointer */
	mutex_unlock(&wl_mutex);
	while (n--)
		dev_put(gone[n]);
}

static int wl_event(struct notifier_block *nb, unsigned long ev, void *ptr)
{
	if (ev == NETDEV_UNREGISTER)
		wl_drop_dev(netdev_notifier_info_to_dev(ptr));
	return NOTIFY_DONE;
}
static struct notifier_block wl_nb = { .notifier_call = wl_event };

/* e = the flow as ft_replace parsed it, hdr = its egress L2 header */
static int up_add(unsigned long cookie, u32 gen, const struct ft_ent *e, const u8 *hdr, int hlen,
		  bool ppp, u32 mtu)
{
	struct up_ent *u = kzalloc(sizeof(*u), GFP_KERNEL);
	unsigned long fl;
	bool live;

	if (!u)
		return -ENOMEM;
	u->cookie = cookie;
	u->gen = gen;
	u->sip = e->sip; u->dip = e->dip; u->nip = e->nip;
	u->sport = e->sport; u->dport = e->dport; u->nport = e->nport;
	u->proto = e->proto; u->snat = e->snat;
	u->iif = e->iif; u->oif = e->oif;
	u->mtu = mtu;
	u->ppp = ppp;
	u->hlen = hlen;
	memcpy(u->hdr, hdr, hlen);
	u->lastused = u->slow = jiffies;

	spin_lock_irqsave(&ft_lock, fl);
	live = ft_gen_live(gen);
	spin_unlock_irqrestore(&ft_lock, fl);
	spin_lock_bh(&up_lock);
	if (up_lookup(cookie)) {
		spin_unlock_bh(&up_lock);
		kfree(u);
		return 0;                               /* already here */
	}
	if (!live || up_n >= UP_MAX) {
		spin_unlock_bh(&up_lock);
		kfree(u);
		return live ? -ENOSPC : -EOPNOTSUPP;
	}
	hash_add_rcu(up_hash, &u->node, up_key(u->sip, u->dip, u->sport, u->dport));
	hash_add(up_chash, &u->cnode, cookie);
	up_n++;
	spin_unlock_bh(&up_lock);
	st_up_flows++;
	return 0;
}

/* Does the switch hand bridge traffic to the CPU with its VLAN tag still on? Since 6.12
 * b53 keeps the CPU port a tagged member and DSA strips the pvid tag in software
 * (untag_vlan_aware_bridge_pvid); the flowtable tuple then calls that VLAN "untagged by
 * hardware", but the FAP sees the frame before DSA does, tag included. */
static bool ft_cpu_tagged(struct net_device *dev)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	struct dsa_port *dp = dsa_port_from_netdev(dev);

	return !IS_ERR(dp) && dp->ds->untag_vlan_aware_bridge_pvid && dsa_port_is_vlan_filtering(dp);
#else
	return false;
#endif
}

/* No index or no flow memory left: take out the flow that has been idle longest, if it has
 * been idle for EVICT_IDLE. Its memory is free once the FAP confirms, so the new flow still
 * fails this time; the flowtable offers a flow again every second while it carries packets,
 * which also proves it is worth a slot. Caller holds ft_mutex. */
static void ft_evict(struct fap_core *fc)
{
	unsigned long fl, old = jiffies - EVICT_IDLE;
	int i, v = -1;

	spin_lock_irqsave(&ft_lock, fl);
	for (i = 0; i < FAPF_MAX; i++) {
		struct ft_ent *e = &fc->ft_tab[i];

		if (e->state == FT_DYING && e->dying_since) {
			v = -1;                         /* room is on its way already */
			break;
		}
		if (e->state == FT_ACTIVE && time_before(e->lastused, old)) {
			old = e->lastused;
			v = i;
		}
	}
	if (v >= 0) {
		ft_account(fc, v, &fc->ft_tab[v], NULL);
		hash_del(&fc->ft_tab[v].node);
		fc->ft_tab[v].state = FT_DYING;
		fc->ft_tab[v].dying_since = jiffies;
	}
	spin_unlock_irqrestore(&ft_lock, fl);
	if (v < 0)
		return;
	st_del++;
	st_evict++;
	if (fap_cmd(fc, 1, v, 0, 0))
		pr_warn_ratelimited("fap: deactivate flow %d (evicted) failed\n", v);
}

/* which check turned the last flow down (source line), and its first actions */
static int rej_line;
static u64 rej_acts;
#define REJ do { rej_line = __LINE__; goto rej; } while (0)

static int ft_replace(struct flow_cls_offload *cls, u32 gen)
{
	struct flow_rule *rule = flow_cls_offload_flow_rule(cls);
	struct flow_action_entry *act;
	struct flow_match_basic basic;
	struct flow_match_ipv4_addrs addrs;
	struct flow_match_ports ports;
	struct net_device *odev = NULL;
	struct ft_ent e = { 0 };
	const struct flow_offload_tuple *tup = (const void *)cls->cookie;
	u8 da[6] = { 0 }, sa[6] = { 0 }, hdr[48];
	u32 nsip, ndip, nsport, ndport, mtu, etag;
	u16 vlan_tci[NF_FLOW_TABLE_ENCAP_MAX];
	bool rs = false, rd = false, ppp_out = false, cpu_tagged = false, up = false;
	int have = 0, i, idx, ret, nvout = 0, nvin = 0, pppin = 0, h;
	int in_i = -1, in_x, out_i, out_x;
	u16 ppp_sid = 0;
	struct fap_core *fc;
	unsigned long fl;

	if (!path_on)
		REJ;
	if (!flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_BASIC) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV4_ADDRS) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_PORTS))
		REJ;
	flow_rule_match_basic(rule, &basic);
	if (basic.key->n_proto != htons(ETH_P_IP))
		REJ;
	e.proto = basic.key->ip_proto;
	if (e.proto != IPPROTO_TCP && e.proto != IPPROTO_UDP)
		REJ;
	flow_rule_match_ipv4_addrs(rule, &addrs);
	flow_rule_match_ports(rule, &ports);
	e.sip = be32_to_cpu(addrs.key->src);
	e.dip = be32_to_cpu(addrs.key->dst);
	e.sport = be16_to_cpu(ports.key->src);
	e.dport = be16_to_cpu(ports.key->dst);
	nsip = e.sip; ndip = e.dip; nsport = e.sport; ndport = e.dport;

	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_META)) {
		struct flow_match_meta meta;
		struct net_device *idev;

		flow_rule_match_meta(rule, &meta);
		e.iif = meta.key->ingress_ifindex;
		idev = dev_get_by_index(&init_net, e.iif);
		if (idev && idev->ieee80211_ptr) {
			up = true;                      /* enters by Wi-Fi: up_hook forwards it */
			ret = wlan && wl_slot(idev) >= 0 ? 0 : -ENODEV;
		} else {
			ret = ft_port(idev, &in_i, &in_x);
			if (!ret)
				cpu_tagged = ft_cpu_tagged(idev);
		}
		if (idev)
			dev_put(idev);
		if (ret < 0)
			REJ;
	}
	if (in_i < 0 && !up)
		REJ;                               /* ingress port unknown: no FAP key */
	e.iport = in_i;

	flow_action_for_each(i, act, &rule->action) {
		switch (act->id) {
		case FLOW_ACTION_MANGLE:
			switch (act->mangle.htype) {
			case FLOW_ACT_MANGLE_HDR_TYPE_ETH:
				ft_mangle_eth(act, da, sa, &have);
				break;
			case FLOW_ACT_MANGLE_HDR_TYPE_IP4:
				if (act->mangle.offset == 12) {
					nsip = be32_to_cpu((__force __be32)act->mangle.val);
					rs = true;
				} else if (act->mangle.offset == 16) {
					ndip = be32_to_cpu((__force __be32)act->mangle.val);
					rd = true;
				} else {
					REJ;
				}
				break;
			case FLOW_ACT_MANGLE_HDR_TYPE_TCP:
			case FLOW_ACT_MANGLE_HDR_TYPE_UDP: {
				u32 v = be32_to_cpu((__force __be32)act->mangle.val);

				if (act->mangle.offset != 0)
					REJ;
				if (act->mangle.mask == ~htonl(0xffff)) {
					ndport = v & 0xffff;
					rd = true;
				} else {
					nsport = v >> 16;
					rs = true;
				}
				break;
			}
			default:
				REJ;
			}
			break;
		case FLOW_ACTION_CSUM:
		case FLOW_ACTION_VLAN_POP:              /* ingress layers: DELETE covers them */
			break;
		case FLOW_ACTION_VLAN_PUSH:
			if (act->vlan.proto != htons(ETH_P_8021Q) || nvout >= NF_FLOW_TABLE_ENCAP_MAX)
				REJ;
			vlan_tci[nvout++] = act->vlan.vid | (act->vlan.prio << VLAN_PRIO_SHIFT);
			break;
		case FLOW_ACTION_PPPOE_PUSH:
			if (ppp_out)
				REJ;
			ppp_out = true;
			ppp_sid = act->pppoe.sid;
			break;
		case FLOW_ACTION_REDIRECT:
			odev = act->dev;
			break;
		default:
			REJ;                       /* tunnels etc.: software */
		}
	}
	if (have != 15 || (rs && rd))
		REJ;
	if (odev && odev->ieee80211_ptr) {
		if (!wlan || ppp_out || nvout || up)
			REJ;
		ret = wl_slot(odev);
		if (ret < 0)
			REJ;
		e.wl = ret + 1;
		out_i = -1;
		out_x = -1;
	} else if (ft_port(odev, &out_i, &out_x) < 0) {
		REJ;
	}
	e.oif = odev->ifindex;
	mtu = clamp_t(u32, odev->mtu, 576, 1500) - (ppp_out ? PPPOE_SES_HLEN : 0);

	if (up)
		goto egress;                            /* arrives as plain Ethernet from mac80211 */

	/* ingress layers of this direction (the cookie is the flowtable tuple) */
	for (i = 0; i < tup->encap_num; i++) {
		if (tup->encap[i].proto == htons(ETH_P_PPP_SES))
			pppin++;
		else if (tup->encap[i].proto == htons(ETH_P_8021Q) &&
			 (!(tup->in_vlan_ingress & BIT(i)) || (cpu_tagged && in_x >= 0)))
			nvin++;         /* on the wire; l2_learn folds an internal port's own
					 * pvid tag into "plain", behind the cascade it counts */
	}
	if (pppin > 1 || nvin > 2 || !l3_off[in_i][nvin][pppin]) {
		st_rej_l2++;                            /* layout not measured yet: software */
		REJ;
	}
	e.rx_l2 = l3_off[in_i][nvin][pppin];
	e.encap = pppin | (ppp_out ? 2 : 0) | (nvout << 4);

egress:
	/* egress, as OpenWrt's DSA taggers build it: DA SA | 8874 4000 000<internal port> |
	 * [ext tag 2000 00<port bit>, only behind the cascade] | [8100 TCI]... | 0800 or 8864 */
	memcpy(hdr, da, 6);
	memcpy(hdr + 6, sa, 6);
	if (e.wl) {
		hdr[12] = 0x08; hdr[13] = 0x00;
		h = ETH_HLEN;
		goto hdr_done;
	}
	hdr[12] = 0x88; hdr[13] = 0x74; hdr[14] = 0x40; hdr[15] = 0x00;
	hdr[16] = 0x00; hdr[17] = out_i;
	h = 18;
	if (out_x >= 0) {
		etag = 0x20000000 | BIT(out_x);
		hdr[h++] = etag >> 24; hdr[h++] = etag >> 16; hdr[h++] = etag >> 8; hdr[h++] = etag;
	}
	/* the kernel lists the layers outermost first (VLAN 848, then PPPoE); PPPoE is always
	 * the innermost one on the wire */
	for (i = 0; i < nvout; i++) {
		hdr[h++] = 0x81; hdr[h++] = 0x00;
		hdr[h++] = vlan_tci[i] >> 8; hdr[h++] = vlan_tci[i];
	}
	if (ppp_out) {
		hdr[h++] = 0x88; hdr[h++] = 0x64;
		hdr[h++] = 0x11; hdr[h++] = 0x00;       /* ver 1 type 1, code 0 (session) */
		hdr[h++] = ppp_sid >> 8; hdr[h++] = ppp_sid;
	} else {
		hdr[h++] = 0x08; hdr[h++] = 0x00;
	}
hdr_done:

	e.snat = !rd;
	e.nip = rd ? ndip : nsip;
	e.nport = rd ? ndport : nsport;
	e.oport = e.wl ? 0x40 | (e.wl - 1) : out_x >= 0 ? 0x80 | out_x : out_i;
	if (up) {
		ret = up_add(cls->cookie, gen, &e, hdr, h, ppp_out, mtu);
		if (ret == -ENOSPC)
			st_full++;
		else if (ret)
			st_rej++;
		return ret;
	}

	fc = core_of(in_i);
	if (fc->dead)
		REJ;
	spin_lock_irqsave(&ft_lock, fl);
	if (ft_lookup(cls->cookie)) {
		spin_unlock_irqrestore(&ft_lock, fl);
		return 0;                               /* already offloaded */
	}
	if (!ft_gen_live(gen)) {                        /* its flowtable is being unbound */
		spin_unlock_irqrestore(&ft_lock, fl);
		REJ;
	}
	if (!fc->ft_nfree) {
		spin_unlock_irqrestore(&ft_lock, fl);
		st_full++;
		ft_evict(fc);
		return -ENOSPC;
	}
	idx = fc->ft_free[--fc->ft_nfree];
	e.fc = fc;
	e.cookie = cls->cookie;
	e.gen = gen;
	e.state = FT_ACTIVE;
	e.lastused = jiffies;
	fc->ft_tab[idx] = e;
	hash_add(ft_hash, &fc->ft_tab[idx].node, cls->cookie);
	spin_unlock_irqrestore(&ft_lock, fl);

	ret = fap_flow_write(fc, idx, &fc->ft_tab[idx], hdr, h, ppp_out, mtu);
	if (ret) {
		spin_lock_irqsave(&ft_lock, fl);
		hash_del(&fc->ft_tab[idx].node);
		fc->ft_tab[idx].state = FT_FREE;
		fc->ft_free[fc->ft_nfree++] = idx;
		spin_unlock_irqrestore(&ft_lock, fl);
		if (ret == -ENOSPC) {
			st_full++;
			ft_evict(fc);
		} else {
			st_rej++;
		}
		return ret;
	}
	st_add++;
	if (e.wl)
		st_wl_flows++;
	return 0;
rej:
	st_rej++;
	rej_acts = 0;
	flow_action_for_each(i, act, &rule->action)
		if (i < 8)
			rej_acts |= (u64)(act->id & 0xff) << (i * 8);
	rej_if[0] = e.iif;
	rej_if[1] = odev ? odev->ifindex : 0;
	return -EOPNOTSUPP;
}

static int ft_destroy(struct flow_cls_offload *cls)
{
	struct fap_core *fc = NULL;
	struct ft_ent *e;
	unsigned long fl;
	int idx = -1;

	spin_lock_irqsave(&ft_lock, fl);
	e = ft_lookup(cls->cookie);
	if (e) {
		fc = e->fc;
		idx = e - fc->ft_tab;
		ft_account(fc, idx, e, NULL);
		hash_del(&e->node);
		e->state = FT_DYING;
		e->dying_since = jiffies;
	}
	spin_unlock_irqrestore(&ft_lock, fl);
	if (!e) {
		struct up_ent *u;

		spin_lock_bh(&up_lock);
		u = up_lookup(cls->cookie);
		if (u)
			up_del(u);
		spin_unlock_bh(&up_lock);
		return u ? 0 : -ENOENT;
	}
	st_del++;
	if (fap_cmd(fc, 1, idx, 0, 0))              /* stock fapPkt_deactivate */
		pr_warn_ratelimited("fap: deactivate flow %d failed\n", idx);
	return 0;
}

static int ft_stats(struct flow_cls_offload *cls)
{
	struct fap_core *fc;
	struct ft_ent *e;
	u32 h, b, dh, db;
	unsigned long fl;
	int idx;

	spin_lock_irqsave(&ft_lock, fl);
	e = ft_lookup(cls->cookie);
	if (!e) {
		struct up_ent *u;

		spin_unlock_irqrestore(&ft_lock, fl);
		spin_lock_bh(&up_lock);
		u = up_lookup(cls->cookie);
		if (u) {
			unsigned long p = READ_ONCE(u->pkts), by = READ_ONCE(u->bytes);

			flow_stats_update(&cls->stats, by - u->r_bytes, p - u->r_pkts, 0,
					  u->lastused, FLOW_ACTION_HW_STATS_DELAYED);
			u->r_pkts = p;
			u->r_bytes = by;
		}
		spin_unlock_bh(&up_lock);
		return u ? 0 : -ENOENT;
	}
	fc = e->fc;
	idx = e - fc->ft_tab;
	h = SD(FLOW_HITS(idx));
	b = SD(FLOW_BYTES(idx));
	dh = h - e->hits + e->c_hits;           /* u32 arithmetic: wrap-safe */
	db = b - e->bytes + e->c_bytes;
	e->hits = h;
	e->bytes = b;
	e->c_hits = e->c_bytes = 0;
	if (dh)
		e->lastused = jiffies;
	flow_stats_update(&cls->stats, db, dh, 0, e->lastused, FLOW_ACTION_HW_STATS_DELAYED);
	spin_unlock_irqrestore(&ft_lock, fl);
	return 0;
}

/* FAP confirmed flow idx is no longer used (stock fapDynMemDoTasklet) */
static void ft_freed(struct fap_core *fc, u32 idx)
{
	unsigned long fl;

	if (idx >= FAPF_MAX)
		return;
	spin_lock_irqsave(&ft_lock, fl);
	if (fc->ft_tab[idx].state == FT_DYING) {
		SD((idx + 0x6890) * 4 + 8) = 0xffffffff;
		SD((idx + 0x664c) * 4 + 4) = 0xffffffff;
		dm_free(fc, fc->ft_tab[idx].st_h, ST_SIZE);
		if (!fc->ft_tab[idx].cmd_shared)
			dm_free(fc, fc->ft_tab[idx].cmd_h, fc->ft_tab[idx].cmd_len);
		fc->ft_tab[idx].state = FT_FREE;
		fc->ft_free[fc->ft_nfree++] = idx;
		st_freed++;
	}
	spin_unlock_irqrestore(&ft_lock, fl);
}

/* q30: w0 >> 24 == 3 -> flow memory freed, w2 & 0xffff = idx. The FAP blocks while q30 is
 * full, so this is drained from NAPI (irq driven) and from the watchdog timer. */
static u32 hostif_drain(struct fap_core *fc)
{
	unsigned long fl;
	u32 n, i, w0, w2;

	spin_lock_irqsave(&fc->hostif_lock, fl);
	n = q_used(fc, Q_HOSTIF);
	for (i = 0; i < n; i++) {
		w0 = __raw_readl(fc->regs + DQM_DATA(Q_HOSTIF, 0));
		(void)__raw_readl(fc->regs + DQM_DATA(Q_HOSTIF, 1));
		w2 = __raw_readl(fc->regs + DQM_DATA(Q_HOSTIF, 2));
		(void)__raw_readl(fc->regs + DQM_DATA(Q_HOSTIF, 3));
		fc->st_hostif++;
		if ((w0 >> 24) == 3)
			ft_freed(fc, w2 & 0xffff);
	}
	spin_unlock_irqrestore(&fc->hostif_lock, fl);
	return n;
}

/* stuck-slot diagnostics: never reuse an idx the FAP has not confirmed */
static void ft_check_stuck(struct fap_core *fc)
{
	unsigned long fl;
	int i;

	if (st_del + st_promo + st_demo == st_freed + st_stuck)
		return;
	spin_lock_irqsave(&ft_lock, fl);
	for (i = 0; i < FAPF_MAX; i++)
		if (fc->ft_tab[i].state == FT_DYING && fc->ft_tab[i].dying_since &&
		    time_after(jiffies, fc->ft_tab[i].dying_since + 5 * HZ)) {
			fc->ft_tab[i].dying_since = 0;
			st_stuck++;
		}
	spin_unlock_irqrestore(&ft_lock, fl);
}

/* ---- hot-flow promotion -------------------------------------------------------------------
 * DSPRAM state slots (28) go to whatever flows open first. Every 0.5 s the busiest flow whose
 * state lives in PSM/QSM is moved into DSPRAM; when DSPRAM is full, the idlest DSPRAM flow is
 * moved out first (if it is clearly colder). A move never leaves a gap: fap4kePkt_activate
 * appends the new node at the END of its hash chain without a duplicate check, so the old node
 * keeps matching until fap4kePkt_deactivate unlinks it (by node pointer); then the new one
 * matches. The command list is shared (the firmware never reads the cmd handle). */
static void ft_promote_fn(struct work_struct *w);
static DECLARE_DELAYED_WORK(promote_work, ft_promote_fn);
static bool promote_on;
static const u8 dm_order_dsp[] = { 0 };
static const u8 dm_order_out[] = { 1, 2 };

/* add what flow i forwarded since the last scan to the totals; caller holds ft_lock. FAP
 * counters read 0xdeadbeef until the activation is processed: such a jump is ignored. */
static void ft_account(struct fap_core *fc, int i, struct ft_ent *e, u32 *hits)
{
	u32 h = SD(FLOW_HITS(i)), b = SD(FLOW_BYTES(i));
	u32 dh = h - e->samp, db = b - e->bsamp;

	e->samp = h;
	e->bsamp = b;
	if (dh > 0x10000000 || db > 0x10000000)
		dh = db = 0;
	fwd_pkts[e->snat] += dh;
	fwd_bytes[e->snat] += db;
	if (hits)
		*hits = dh;
}

/* caller holds ft_mutex */
static int ft_move(struct fap_core *fc, int a, const u8 *order, int n)
{
	struct ft_ent *ea = &fc->ft_tab[a], *eb;
	u32 st_h, i, h, b;
	unsigned long fl;
	int bi;

	spin_lock_irqsave(&ft_lock, fl);
	if (ea->state != FT_ACTIVE || !fc->ft_nfree || dm_alloc(fc, ST_SIZE, order, n, &st_h)) {
		spin_unlock_irqrestore(&ft_lock, fl);
		return -ENOSPC;
	}
	bi = fc->ft_free[--fc->ft_nfree];
	eb = &fc->ft_tab[bi];
	*eb = *ea;
	INIT_HLIST_NODE(&eb->node);
	eb->state = FT_MOVING;                  /* invisible until switched over */
	eb->st_h = st_h;
	eb->cmd_shared = 0;
	spin_unlock_irqrestore(&ft_lock, fl);

	for (i = 0; i < 0x50; i += 4)
		SD(FLOW_BASE(bi) + i) = SD(FLOW_BASE(a) + i);
	SD(FLOW_HITS(bi)) = 0;
	SD(FLOW_BYTES(bi)) = 0;
	SD((bi + 0x6890) * 4 + 8) = st_h;
	SD((bi + 0x664c) * 4 + 4) = ea->cmd_h;
	wmb();
	if (fap_cmd(fc, 0, bi, 0, 0)) {
		spin_lock_irqsave(&ft_lock, fl);
		dm_free(fc, st_h, ST_SIZE);
		eb->state = FT_FREE;
		fc->ft_free[fc->ft_nfree++] = bi;
		spin_unlock_irqrestore(&ft_lock, fl);
		return -EIO;
	}

	spin_lock_irqsave(&ft_lock, fl);
	ft_account(fc, a, ea, NULL);
	h = SD(FLOW_HITS(a));
	b = SD(FLOW_BYTES(a));
	eb->c_hits = ea->c_hits + (h - ea->hits);
	eb->c_bytes = ea->c_bytes + (b - ea->bytes);
	eb->hits = eb->bytes = eb->samp = eb->bsamp = 0;
	hash_del(&ea->node);
	ea->state = FT_DYING;
	ea->cmd_shared = 1;
	ea->dying_since = jiffies;
	eb->state = FT_ACTIVE;
	hash_add(ft_hash, &eb->node, eb->cookie);
	spin_unlock_irqrestore(&ft_lock, fl);

	if (fap_cmd(fc, 1, a, 0, 0))
		pr_warn_ratelimited("fap: deactivate flow %d (moved) failed\n", a);
	return 0;
}

/* every 0.5 s: totals for /proc (exact, nothing else reads the counters that often) and
 * moving the hottest flow outside DSPRAM in, the coldest DSPRAM flow out if it has to */
static void ft_promote_core(struct fap_core *fc)
{
	u32 r, hot_r = 0, cold_r = ~0u;
	int i, hot = -1, cold = -1, thr = READ_ONCE(promote);
	bool dsp = READ_ONCE(stmask) & 1;
	unsigned long fl;

	if (fc->dead)
		return;
	spin_lock_irqsave(&ft_lock, fl);
	for (i = 0; i < FAPF_MAX; i++) {
		struct ft_ent *e = &fc->ft_tab[i];

		if (e->state != FT_ACTIVE)
			continue;
		ft_account(fc, i, e, &r);
		if (r)
			e->lastused = jiffies;          /* ft_evict's clock; ft_stats agrees */
		if (!(e->st_h >> 29)) {
			if (r < cold_r) {
				cold_r = r;
				cold = i;
			}
		} else if (r > hot_r) {
			hot_r = r;
			hot = i;
		}
	}
	spin_unlock_irqrestore(&ft_lock, fl);

	if (dsp && thr > 0 && hot >= 0 && hot_r >= thr) {
		if (!ft_move(fc, hot, dm_order_dsp, 1))
			st_promo++;
		else if (cold >= 0 && cold_r * 4 < hot_r && !ft_move(fc, cold, dm_order_out, 2))
			st_demo++;                      /* its DSPRAM slot is free on the next scan */
	}
}

static void ft_promote_fn(struct work_struct *w)
{
	struct fap_core *fc;

	if (!promote_on || !path_on)
		return;
	mutex_lock(&ft_mutex);
	for_each_core(fc)
		ft_promote_core(fc);
	mutex_unlock(&ft_mutex);
	if (promote_on)
		schedule_delayed_work(&promote_work, HZ / 2);
}

static void promote_start(void)
{
	promote_on = true;
	schedule_delayed_work(&promote_work, HZ / 2);
}

static void promote_stop(void)
{
	promote_on = false;
	cancel_delayed_work_sync(&promote_work);
}

/* A flowtable went away (offloading switched off, firewall reload) without a DESTROY per
 * flow: take its flows out of the FAP, or it keeps forwarding connections Linux forgot. */
static void ft_flush_fn(struct work_struct *w)
{
	struct fap_core *fc;
	unsigned long fl;
	int i;

	mutex_lock(&ft_mutex);
	for_each_core(fc)
	for (i = 0; i < FAPF_MAX && !fc->dead && path_on; i++) {
		struct ft_ent *e = &fc->ft_tab[i];

		spin_lock_irqsave(&ft_lock, fl);
		if (e->state != FT_ACTIVE || ft_gen_live(e->gen)) {
			spin_unlock_irqrestore(&ft_lock, fl);
			continue;
		}
		ft_account(fc, i, e, NULL);
		hash_del(&e->node);
		e->state = FT_DYING;
		e->dying_since = jiffies;
		spin_unlock_irqrestore(&ft_lock, fl);
		st_del++;
		if (fap_cmd(fc, 1, i, 0, 0))
			pr_warn_ratelimited("fap: deactivate flow %d (flush) failed\n", i);
	}
	{
		struct hlist_node *tmp;
		struct up_ent *u;
		bool live;

		spin_lock_bh(&up_lock);
		hash_for_each_safe(up_chash, i, tmp, u, cnode) {
			spin_lock_irqsave(&ft_lock, fl);
			live = ft_gen_live(u->gen);
			spin_unlock_irqrestore(&ft_lock, fl);
			if (!live)
				up_del(u);
		}
		spin_unlock_bh(&up_lock);
	}
	mutex_unlock(&ft_mutex);
}
static DECLARE_WORK(ft_flush_work, ft_flush_fn);

static int ft_block_cb(enum tc_setup_type type, void *type_data, void *cb_priv)
{
	struct flow_cls_offload *cls = type_data;

	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;
	switch (cls->command) {
	case FLOW_CLS_REPLACE: {
		int ret;

		mutex_lock(&ft_mutex);
		ret = ft_replace(cls, (unsigned long)cb_priv);
		mutex_unlock(&ft_mutex);
		return ret;
	}
	case FLOW_CLS_DESTROY: {
		int ret;

		mutex_lock(&ft_mutex);
		ret = ft_destroy(cls);
		mutex_unlock(&ft_mutex);
		return ret;
	}
	case FLOW_CLS_STATS:
		return ft_stats(cls);
	default:
		return -EOPNOTSUPP;
	}
}

/* lan* / wan bind via DSA -> extsw -> eth0; eth0 (bcm6368-enetsw) has no ndo_setup_tc, so we
 * give it a copy of its netdev_ops with one added */
static LIST_HEAD(ft_cb_list);
static const struct net_device_ops *ft_orig_ops;
static struct net_device_ops ft_eth_ops;

static int ft_setup_block(struct net_device *dev, struct flow_block_offload *f)
{
	struct flow_block_cb *cb;
	unsigned long fl;
	int i, slot = -1;

	if (f->binder_type != FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS)
		return -EOPNOTSUPP;
	f->driver_block_list = &ft_cb_list;
	switch (f->command) {
	case FLOW_BLOCK_BIND:
		if (!ft || !path_on || all_dead())
			return -EOPNOTSUPP;
		cb = flow_block_cb_lookup(f->block, ft_block_cb, dev);
		if (cb) {
			flow_block_cb_incref(cb);
			return 0;
		}
		spin_lock_irqsave(&ft_lock, fl);
		for (i = 0; i < FT_BLOCKS; i++) {
			if (ft_blk[i].n && ft_blk[i].b == f->block) {
				slot = i;
				break;
			}
			if (!ft_blk[i].n && slot < 0)
				slot = i;
		}
		if (slot >= 0 && !ft_blk[slot].n) {
			ft_blk[slot].b = f->block;
			ft_blk[slot].gen = ++ft_gen;
		}
		if (slot >= 0)
			ft_blk[slot].n++;
		spin_unlock_irqrestore(&ft_lock, fl);
		if (slot < 0)
			return -ENOSPC;
		cb = flow_block_cb_alloc(ft_block_cb, dev, (void *)(unsigned long)ft_blk[slot].gen,
					 NULL);
		if (IS_ERR(cb)) {
			spin_lock_irqsave(&ft_lock, fl);
			ft_blk[slot].n--;
			spin_unlock_irqrestore(&ft_lock, fl);
			return PTR_ERR(cb);
		}
		flow_block_cb_incref(cb);
		flow_block_cb_add(cb, f);
		list_add_tail(&cb->driver_list, &ft_cb_list);
		__module_get(THIS_MODULE);              /* no rmmod while the firewall uses us */
		ft_binds++;
		return 0;
	case FLOW_BLOCK_UNBIND:
		cb = flow_block_cb_lookup(f->block, ft_block_cb, dev);
		if (!cb)
			return -ENOENT;
		if (!flow_block_cb_decref(cb)) {
			flow_block_cb_remove(cb, f);
			list_del(&cb->driver_list);
			ft_binds--;
			spin_lock_irqsave(&ft_lock, fl);
			for (i = 0; i < FT_BLOCKS; i++)
				if (ft_blk[i].n && ft_blk[i].b == f->block && !--ft_blk[i].n)
					schedule_work(&ft_flush_work);
			spin_unlock_irqrestore(&ft_lock, fl);
			module_put(THIS_MODULE);
		}
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

static int ft_setup_tc(struct net_device *dev, enum tc_setup_type type, void *type_data)
{
	if (type == TC_SETUP_FT)
		return ft_setup_block(dev, type_data);
	if (ft_orig_ops && ft_orig_ops->ndo_setup_tc)
		return ft_orig_ops->ndo_setup_tc(dev, type, type_data);
	return -EOPNOTSUPP;
}

static const struct kernel_param_ops ft_ops = { .set = param_set_int, .get = param_get_int };
module_param_cb(ft, &ft_ops, &ft, 0644);
MODULE_PARM_DESC(ft, "accept flowtable hw offload (run 'fw4 reload' after changing)");

/* ------------------------------------------------------------------ cascade flow control */
/* The FAP forwards WAN bursts at gigabit line rate into the BCM53125 behind internal port 6. A
 * 100 Mbit jack (or any slower port) behind it overflows the BCM53125's small packet buffer and
 * drops (extsw p08_RxDiscarded), and TCP backs off. With 802.3x pause on the cascade the
 * BCM53125 holds the internal switch instead of dropping (stock does the same). Set through the
 * b53 driver's own phylink_mac_link_up, on both ends of every switch-to-switch link. */
#if CASCADE_PAUSE_BY_DRIVER
static int cpause = 1;
module_param(cpause, int, 0444);
MODULE_PARM_DESC(cpause, "802.3x pause on the switch cascade while loaded (default 1)");
static int cpause_links;

static void cascade_port_pause(struct dsa_port *dp, bool on)
{
	struct dsa_switch *ds = dp->ds;
	phy_interface_t mode = PHY_INTERFACE_MODE_RGMII;
	struct device_node *fl;
	u32 speed = SPEED_1000;

	if (!ds->ops->phylink_mac_link_up || !dp->dn)
		return;
	of_get_phy_mode(dp->dn, &mode);
	fl = of_get_child_by_name(dp->dn, "fixed-link");
	if (!fl)
		return;                         /* only fixed links are forced by the driver */
	of_property_read_u32(fl, "speed", &speed);
	of_node_put(fl);
	ds->ops->phylink_mac_link_up(ds, dp->index, MLO_AN_FIXED, mode, NULL, speed, DUPLEX_FULL,
				     on, on);
}

static void cascade_pause(bool on)
{
	struct net_device *nd;
	struct dsa_port *up;

	cpause_links = 0;
	rtnl_lock();
	for_each_netdev(&init_net, nd) {
		/* a DSA user port that is also the conduit of another switch = a cascade link */
		if (!nd->dsa_ptr)
			continue;
		up = dsa_port_from_netdev(nd);
		if (IS_ERR(up))
			continue;
		cascade_port_pause(up, on);             /* upstream end (internal switch port) */
		cascade_port_pause(nd->dsa_ptr, on);    /* downstream end (BCM53125 IMP) */
		cpause_links++;
		pr_info("fap: %s: pause %s on cascade link\n", nd->name, on ? "on" : "off");
	}
	rtnl_unlock();
}
#else
static const int cpause, cpause_links;	/* 6.x: the device tree sets it */
static inline void cascade_pause(bool on) { }
#endif

static void ft_hook(void)
{
	ft_eth = dev_get_by_name(&init_net, ifname);
	if (!ft_eth)
		return;
	rtnl_lock();
	ft_orig_ops = ft_eth->netdev_ops;
	ft_eth_ops = *ft_orig_ops;
	ft_eth_ops.ndo_setup_tc = ft_setup_tc;
	ft_eth->netdev_ops = &ft_eth_ops;
	rtnl_unlock();
}

static void ft_unhook(void)
{
	struct net_device *eth;
	struct fap_core *fc;
	int i;

	if (!ft_eth)
		return;
	rtnl_lock();
	ft_eth->netdev_ops = ft_orig_ops;
	rtnl_unlock();
	synchronize_net();
	mutex_lock(&ft_mutex);
	for_each_core(fc)
		for (i = 0; i < FAPF_MAX; i++)  /* binds are gone (module refs) */
			if (fc->ft_tab[i].state == FT_ACTIVE && fap_cmd(fc, 1, i, 0, 0))
				pr_warn_ratelimited("fap: deactivate flow %d (unhook) failed\n", i);
	mutex_unlock(&ft_mutex);
	eth = ft_eth;
	WRITE_ONCE(ft_eth, NULL);
	synchronize_net();                      /* up_hook may be sending on it */
	dev_put(eth);
}

/* ------------------------------------------------------------------ receive path */

/* return buffers to the FAP free queue: one free-space read per batch */
static void rx_return_flush(struct fap_core *fc)
{
	int i = 0, t = 0;
	u32 f;

	while (i < fc->ret_n) {
		f = __raw_readl(fc->regs + DQM_FREE(Q_FREEBUF)) & 0x3fff;
		if (!f) {
			if (++t > 200) {                /* FAP not consuming: give up, keep pool */
				fc->st_rx_drop += fc->ret_n - i;
				break;
			}
			udelay(1);
			continue;
		}
		for (; f && i < fc->ret_n; f--, i++) {
			__raw_writel(LCHAN, fc->regs + DQM_DATA(Q_FREEBUF, 0));
			__raw_writel(fc->ret_buf[i], fc->regs + DQM_DATA(Q_FREEBUF, 1));
		}
	}
	fc->ret_n = 0;
}

static inline void rx_return(struct fap_core *fc, u32 data)
{
	if (fc->ret_n == ARRAY_SIZE(fc->ret_buf))
		rx_return_flush(fc);
	fc->ret_buf[fc->ret_n++] = data;
}

/* hand a buffer to the device: write back the slot tag, drop every cached line */
static inline void rx_buf_to_dev(void *head)
{
	dma_sync_single_for_device(dma_dev, virt_to_phys(head), RXBUF_SIZE, DMA_BIDIRECTIONAL);
}

/* Wi-Fi frame from the FAP (type 2). m0 = data as the FAP received it, len without FCS.
 * Returns 0 = bad (caller recycles), 1 = copied (caller recycles), 2 = buffer taken. */
static int wl_frame(struct fap_core *fc, void *head, u32 m0, u32 len)
{
	u32 meta = *(u32 *)(m0 - WL_META), nlen, slot = *(u32 *)head;
	int adj = (meta >> 8) & 0x7f, ret = 1;
	struct net_device *dev;
	struct sk_buff *skb;
	u8 *data;

	if (meta & 0x8000)
		adj = -adj;                     /* header shrank: the frame starts later */
	data = (u8 *)m0 - adj;
	nlen = len + adj;
	if ((meta & 0xff) >= WL_SLOTS || nlen < ETH_HLEN + 20 || nlen > 1518 ||
	    data < (u8 *)head + 64 || data[12] != 0x08 || data[13] != 0x00)
		return 0;
	dev = rcu_dereference(wl_dev[meta & 0xff]);
	if (!dev || !netif_running(dev))
		return 0;

	skb = NULL;
	if (nlen >= copybreak && slot < rx_bds && fc->rxbufs[slot] == head &&
	    data - (u8 *)head + nlen <= SKB_WITH_OVERHEAD(RXBUF_SIZE)) {
		void *nb = napi_alloc_frag(RXBUF_SIZE);

		if (nb) {
			skb = build_skb(head, RXBUF_SIZE);
			if (skb) {
				skb_reserve(skb, data - (u8 *)head);
				skb_put(skb, nlen);
				*(u32 *)nb = slot;
				rx_buf_to_dev(nb);
				fc->rxbufs[slot] = nb;
				rx_return(fc, (u32)nb + RXBUF_DATA);
				ret = 2;
			} else {
				skb_free_frag(nb);
			}
		}
	}
	if (!skb) {
		skb = napi_alloc_skb(&fc->napi, nlen);
		if (!skb)
			return 0;
		skb_put_data(skb, data, nlen);
	}
	skb_reset_mac_header(skb);
	skb_set_network_header(skb, ETH_HLEN);
	skb->protocol = htons(ETH_P_IP);
	skb->dev = dev;
	if (dev_queue_xmit(skb) == NET_XMIT_SUCCESS)
		st_wl_tx++;
	else
		st_wl_drop++;
	return ret;
}

static void rx_frame(struct fap_core *fc, u32 m0, u32 m1)
{
	void *head = (void *)(m0 - RXBUF_DATA);
	u32 len = (m1 >> 16) & 0xfff, slot;
	struct sk_buff *skb;

	if (m0 < 0x80000000 || m0 >= 0x90000000) {
		fc->st_rx_drop++;
		return;                                 /* not one of ours: never touch it */
	}
	if (len <= 4 || len > 2048) {
		fc->st_rx_drop++;
		goto recycle;
	}
	len -= 4;                                       /* FCS */
	if (unlikely((m1 >> 28) == 2)) {                /* routed by the FAP, for Wi-Fi */
		dma_sync_single_for_cpu(dma_dev, virt_to_phys((void *)(m0 - WL_META)),
					WL_META + len, DMA_FROM_DEVICE);
		switch (wl_frame(fc, head, m0, len)) {
		case 2:
			return;                         /* zero-copy: the buffer went with the skb */
		case 0:
			st_wl_drop++;
		}
		goto recycle;
	}
	dma_sync_single_for_cpu(dma_dev, virt_to_phys((void *)m0), len, DMA_FROM_DEVICE);
	l2_learn((const u8 *)m0, len);
	slot = *(u32 *)head;

	/* zero-copy: the stack gets this buffer, the FAP a fresh one */
	if (len >= copybreak && slot < rx_bds && fc->rxbufs[slot] == head &&
	    RXBUF_DATA + len <= SKB_WITH_OVERHEAD(RXBUF_SIZE)) {
		void *nb = napi_alloc_frag(RXBUF_SIZE);

		if (nb) {
			skb = build_skb(head, RXBUF_SIZE);
			if (skb) {
				skb_reserve(skb, RXBUF_DATA);
				skb_put(skb, len);
				*(u32 *)nb = slot;
				rx_buf_to_dev(nb);
				fc->rxbufs[slot] = nb;
				rx_return(fc, (u32)nb + RXBUF_DATA);
				skb->protocol = eth_type_trans(skb, ndev);
				napi_gro_receive(&fc->napi, skb);
				fc->st_rx++;
				fc->st_rx_zc++;
				return;
			}
			skb_free_frag(nb);
		}
	}
	skb = napi_alloc_skb(&fc->napi, len);
	if (likely(skb)) {
		skb_put_data(skb, (void *)m0, len);
		skb->protocol = eth_type_trans(skb, ndev);
		napi_gro_receive(&fc->napi, skb);
		fc->st_rx++;
		fc->st_rx_cp++;
	} else {
		fc->st_rx_drop++;
	}
recycle:
	rx_return(fc, m0);
}

static int rx_queue(struct fap_core *fc, int q, int budget)
{
	u32 n = min_t(u32, q_used(fc, q), budget), i, m0, m1;

	for (i = 0; i < n; i++) {
		m0 = __raw_readl(fc->regs + DQM_DATA(q, 0));
		m1 = __raw_readl(fc->regs + DQM_DATA(q, 1));
		rx_frame(fc, m0, m1);
	}
	return n;
}

static int fap_poll(struct napi_struct *napi, int budget)
{
	struct fap_core *fc = container_of(napi, struct fap_core, napi);
	int done = rx_queue(fc, Q_RX_HI, budget);
	u32 hd;

	if (done < budget)
		done += rx_queue(fc, Q_RX_LO, budget - done);
	rx_return_flush(fc);
	hd = hostif_drain(fc);

	if (done < budget) {
		/* latched status is W1C: clear first, then re-check so nothing is missed. Only
		 * keep polling if this round did work (never spin on a status bit alone). */
		__raw_writel(IRQ_QMASK, fc->regs + DQM_IRQ_STAT);
		if ((done || hd) && (__raw_readl(fc->regs + DQM_AVAIL) & IRQ_QMASK))
			return budget;
		if (napi_complete_done(napi, done))
			irqmask_update(fc, 0, IRQ_DQM);
	}
	return done;
}

static irqreturn_t fap_isr(int irq, void *d)
{
	struct fap_core *fc = d;
	u32 st = fr(fc, F_IRQ_STATUS) & fr(fc, F_IRQ_MASK);

	if (!st)
		return IRQ_NONE;
	fc->st_irqs++;
	if (st & IRQ_MBOX)
		mbox_service(fc);
	if (st & IRQ_DQM) {
		irqmask_update(fc, IRQ_DQM, 0);
		napi_schedule(&fc->napi);
	}
	return IRQ_HANDLED;
}

/* ------------------------------------------------------------------ watchdog / fallback */
/* switch CPU queue -> DMA pair: robo page 0 reg 0xac, 2 bits per queue q at bit (q + 8) * 2.
 * Off = back to pair 0, Linux. */
static DEFINE_SPINLOCK(steer_lock);
static void steer(struct fap_core *fc, bool on)
{
	unsigned long fl;
	u32 v;
	int q;

	spin_lock_irqsave(&steer_lock, fl);
	v = __raw_readl(robo + 0xac);
	for (q = 0; q < 4; q++)
		if (fc->rxq & BIT(q))
			v = (v & ~(3u << ((q + 8) * 2))) | ((on ? fc->lch : 0u) << ((q + 8) * 2));
	__raw_writel(v, robo + 0xac);
	fc->steering = on;
	spin_unlock_irqrestore(&steer_lock, fl);
}

/* A core that died leaves frames in its rx DMA channel that the switch has already handed
 * over, and the switch delivers nothing to any pair until they are taken. Stop the core and
 * let the channel run into the sentinel buffer; the timer calls this again while the channel
 * is stopped. */
static void pair_drain(struct fap_core *fc)
{
	void __iomem *ring = (void __iomem *)fc->rx_ring, *c = dma + 0x200 + RX_IUDMA * 0x10;
	int i, n = min(rx_bds, 32);

	if (!fc->rx_ring || !fc->sentinel || (__raw_readl(c) & 1))
		return;
	for (i = 0; i < n; i++) {                       /* len 0x600, OWN, last one WRAP */
		__raw_writel(0x06008000 | (i == n - 1 ? 0x1000 : 0), ring + i * 8);
		__raw_writel(virt_to_phys(fc->sentinel) + 0xd0, ring + i * 8 + 4);
	}
	for (i = 1; i < 4; i++)
		__raw_writel(0, dma + 0x400 + RX_IUDMA * 0x10 + i * 4);
	__raw_writel(fc->rx_ring & 0x1fffffff, dma + 0x400 + RX_IUDMA * 0x10);
	__raw_writel(7, c + 4);
	__raw_writel(0, c + 8);
	__raw_writel(1, c);
	fc->st_drain++;
}

static void fap_fallback(struct fap_core *fc, const char *why)
{
	if (fc->dead)
		return;
	fc->fail_reason = why;
	fc->dead = true;                                /* commands fail fast, no new flows */
	if (fc->steering) {
		struct fap_core *o = &core[fc == core];

		steer(fc, false);
		if (ncores > 1 && o->steering && !o->dead) {    /* the other core takes over */
			o->rxq |= fc->rxq;
			steer(o, true);
		}
	}
	fw(fc, F_4KE_CTRL, fr(fc, F_4KE_CTRL) | 1);
	__raw_writel(0, dma + 0x200 + RX_IUDMA * 0x10);
	pair_drain(fc);
	pr_err("fap: FAP%d: %s - its traffic goes to %s. Restart with: fapctl start\n", fc->id, why,
	       all_dead() ? "Linux (plain OpenWrt)" : "the other core");
}

static bool fap_canaries_ok(struct fap_core *fc)
{
	return __raw_readl(fc->psm + 0x24) == 0x5b9c && __raw_readl(fc->psm + 0x28) == 0x12345678 &&
	       __raw_readl(fc->psm + 0x644) == 0x12345678 && __raw_readl(fc->psm + 0x3468) == 0x12345678 &&
	       __raw_readl(fc->psm + 0x3470) == 0x12345678;
}

static void wd_fn(struct timer_list *t)
{
	struct fap_core *fc = from_timer(fc, t, wd_timer);

	if (!fc->irq_on)
		mbox_service(fc);                         /* boot: poll the mailbox */
	if (path_on && !fc->dead) {
		hostif_drain(fc);
		ft_check_stuck(fc);
		if (wd_timeout && time_after(jiffies, fc->ka_last + wd_timeout * HZ))
			fap_fallback(fc, "FAP keepalive lost");
		else if (READ_ONCE(fc->cmd_stuck))
			fap_fallback(fc, "FAP stopped taking commands");
		else if (!fap_canaries_ok(fc)) {
			if (++fc->canary_bad >= 2)
				fap_fallback(fc, "FAP memory canaries damaged");
		} else {
			fc->canary_bad = 0;
		}
	}
	if (fc->dead)
		pair_drain(fc);
	mod_timer(&fc->wd_timer, jiffies + (fc->irq_on ? HZ / 10 : 1));
}

/* ------------------------------------------------------------------ hardware helpers */
static u32 psm_alloc(struct fap_core *fc, u32 size)
{
	u32 p = __raw_readl(fc->psm + 0x346c), e;

	if (!p)
		return 0;
	e = p + size;
	if (e > CKSEG1ADDR(fap_psm_phys[fc->id]) + 0x3468)
		return 0;
	__raw_writel((e + 15) & ~15, fc->psm + 0x346c);
	return p;
}

/* pop every token still in a queue (only valid while the 4KE is held) */
static int dqm_flush_all(struct fap_core *fc)
{
	int q, left = 0;

	for (q = 0; q < 32; q++) {
		u32 depth = __raw_readl(fc->regs + DQM_CFG(q, 2)) >> 16;
		u32 tw = (__raw_readl(fc->regs + DQM_CFG(q, 0)) & 3) + 1, sp, sp2, n = 0, i;

		if (!depth || depth > 0x3fff)
			continue;
		sp = __raw_readl(fc->regs + DQM_FREE(q)) & 0x3fff;
		while (sp < depth && n++ < 4096) {
			for (i = 0; i < tw; i++)
				(void)__raw_readl(fc->regs + DQM_DATA(q, i));
			sp2 = __raw_readl(fc->regs + DQM_FREE(q)) & 0x3fff;
			if (sp2 == sp)
				break;
			sp = sp2;
		}
		left += depth - sp;
	}
	return left;
}

/* State that the FAP soft reset does NOT clear and that the firmware's reset code (it enables
 * interrupts as its first instruction) would trip over: SoC irq masks for the FAP cores
 * (perf 0x1828..0x1840), FAP-local irq mask, firmware timers, "packet done" irqs of its pair. */
static void fap_quiesce_irqs(struct fap_core *fc)
{
	int ch;

	__raw_writel(0, perf + (fc->id ? 0x1828 : 0x1838));
	__raw_writel(0, perf + (fc->id ? 0x1830 : 0x1840));
	fw(fc, F_IRQ_MASK0, 0);
	fw(fc, F_IRQ_LMASK, 0);
	fw(fc, F_TMR0, 0);
	fw(fc, F_TMR1, 0);
	fw(fc, F_IRQ_CLR, 3);
	for (ch = RX_IUDMA; ch <= TX_IUDMA; ch++) {
		void __iomem *c = dma + 0x200 + ch * 0x10;

		__raw_writel(0, c);                     /* channel off */
		__raw_writel(0, c + 8);                 /* irq mask off */
		__raw_writel(7, c + 4);                 /* ack (W1C) */
	}
}

static void fap_hold_reset(struct fap_core *fc)
{
	fw(fc, F_4KE_CTRL, fr(fc, F_4KE_CTRL) | 1);
	udelay(100);
	__raw_writel(__raw_readl(perf + PERF_SOFTRST) & ~fap_soft_rst[fc->id], perf + PERF_SOFTRST);
	udelay(100);
}

/* ------------------------------------------------------------------ /proc/fap */
static struct proc_dir_entry *proc_dir;

/*
 * The FAP firmware keeps its own load figures at the start of its PSM:
 * word 0 = index of the newest sample, words 1-8 = busy-cycle samples
 * (8-entry ring). 20,000,000 = 100 %, same scale the stock driver prints.
 */
static void fap_print_load(struct fap_core *fc, struct seq_file *m, const char *p)
{
	u32 idx = __raw_readl(fc->psm);
	int i;

	if (idx >= 8) {
		seq_printf(m, "%sfap cpu load: n/a\n", p);
		return;
	}
	seq_printf(m, "%sfap cpu load (newest first):", p);
	for (i = 0; i < 8; i++) {
		u32 v = __raw_readl(fc->psm + 4 + idx * 4);

		seq_printf(m, " %u%%", (((v * 2) / 5) * 100) / 40000000);
		idx = idx ? idx - 1 : 7;
	}
	seq_puts(m, "\n");
}

/* interface name for /proc/fap/flows; caller holds rcu_read_lock */
static const char *ifname_of(int ifindex)
{
	struct net_device *d = ifindex ? dev_get_by_index_rcu(&init_net, ifindex) : NULL;

	return d ? d->name : "?";
}

/* totals first, in the format LuCI reads; then one block per core ("fap1 " in front of the
 * second core's lines) */
static int stats_show(struct seq_file *m, void *v)
{
	struct fap_core *fc;
	unsigned long rx = 0, zc = 0, cp = 0, drop = 0;
	int i, act = 0, dying = 0, max = 0, dead = 0;

	for_each_core(fc) {
		int a = 0, d = 0, used = 0, room = 0;

		for (i = 0; i < FAPF_MAX; i++) {
			a += fc->ft_tab[i].state == FT_ACTIVE;
			d += fc->ft_tab[i].state == FT_DYING;
		}
		/* "max" is what fits: the flow memory runs out long before the 512 indices do
		 * (HP only takes command lists, so its free space does not count) */
		for (i = 0; i < ARRAY_SIZE(fc->dm); i++) {
			used += fc->dm[i].used;
			if (i != 3)
				room += fc->dm[i].units - fc->dm[i].used;
		}
		room /= a + d >= 16 ? DIV_ROUND_UP(used, a + d) : (ST_SIZE + 0x58) / DM_UNIT;
		act += a;
		dying += d;
		max += min(FAPF_MAX, a + d + room);
		dead += fc->dead;
		rx += fc->st_rx;
		zc += fc->st_rx_zc;
		cp += fc->st_rx_cp;
		drop += fc->st_rx_drop;
	}
	fc = core;
	if (dead == ncores)
		seq_printf(m, "state FAILED: %s\n", fc->fail_reason);
	else if (dead)
		seq_printf(m, "state running on one core (FAP%d: %s)\n", !core[0].dead,
			   core[!core[0].dead].fail_reason);
	else
		seq_printf(m, "state %s\n", path_on ? "running" : "idle");
	seq_printf(m, "cores %d\n", ncores);
	seq_printf(m, "flows active %d dying %d max %d\n", act, dying, max);
	seq_printf(m, "flows added %lu rejected %lu (layout unknown %lu) full %lu deleted %lu freed %lu stuck %lu evicted %lu\n",
		   st_add, st_rej, st_rej_l2, st_full, st_del, st_freed, st_stuck, st_evict);
	seq_printf(m, "dspram moves: promoted %lu demoted %lu\n", st_promo, st_demo);
	{
		u64 b[2], p[2];
		unsigned long fl;

		spin_lock_irqsave(&ft_lock, fl);        /* 64-bit reads on a 32-bit CPU */
		memcpy(b, fwd_bytes, sizeof(b));
		memcpy(p, fwd_pkts, sizeof(p));
		spin_unlock_irqrestore(&ft_lock, fl);
		seq_printf(m, "forwarded down %llu bytes %llu packets up %llu bytes %llu packets\n",
			   b[0], p[0], b[1], p[1]);
	}
	seq_printf(m, "to_linux %lu zero_copy %lu copied %lu dropped %lu\n", rx, zc, cp, drop);
	for (i = 0; i < IPORTS; i++)
		if (l3_off[i][0][0] | l3_off[i][1][0] | l3_off[i][0][1] | l3_off[i][1][1])
			seq_printf(m, "ingress L3 offset port %d: plain %u vlan %u pppoe %u vlan+pppoe %u"
				   " (pvid %u, first tag vid %d)\n",
				   i, l3_off[i][0][0], l3_off[i][1][0], l3_off[i][0][1],
				   l3_off[i][1][1], port_pvid(i),
				   seen_vid[i] == 0xffff ? -1 : seen_vid[i]);
	seq_printf(m, "ingress L3 offset changes %lu, odd frames %lu\n", st_l3chg, st_l3odd);
	seq_printf(m, "flowtable binds %d\n", ft_binds);
	/* read back from the switch: page 0 GMII port override of port 6 (the cascade),
	 * 0x40 override on, 0x20 tx pause, 0x10 rx pause */
	seq_printf(m, "cascade pause %s (1 link)\n",
		   (__raw_readb(robo + 0x58 + 6) & 0x70) == 0x70 ? "on" : "off");
	seq_printf(m, "switch cpu queue map 0x%08x, wan port %d\n", __raw_readl(robo + 0xac),
		   wan_port);
	seq_printf(m, "wifi %s: flows %lu sent %lu dropped %lu\n", wlan ? "on" : "off",
		   st_wl_flows, st_wl_tx, st_wl_drop);
	seq_printf(m, "from wifi: flows %d added %lu sent %lu dropped %lu\n", up_n, st_up_flows,
		   st_up_tx, st_up_drop);
	rcu_read_lock();
	seq_printf(m, "last rejected: in %s out %s (check %d, actions %016llx)\n", ifname_of(rej_if[0]),
		   ifname_of(rej_if[1]), rej_line, rej_acts);
	rcu_read_unlock();

	for_each_core(fc) {
		const char *p = fc != core ? "fap1 " : "";
		int a = 0;

		for (i = 0; i < FAPF_MAX; i++)
			a += fc->ft_tab[i].state == FT_ACTIVE;
		seq_printf(m, "%score %d pair %d queues %x flows %d to_linux %lu\n", p, fc->id,
			   fc->lch, fc->steering ? fc->rxq : 0, a, fc->st_rx);
		seq_printf(m, "%skeepalives %u (last %u ms ago)\n", p, fc->keepalive - 1,
			   jiffies_to_msecs(jiffies - fc->ka_last));
		fap_print_load(fc, m, p);
		seq_printf(m, "%sflow memory used: dspram %u/%u psm %u/%u qsm %u/%u hp %u/%u bytes\n", p,
			   fc->dm[0].used * DM_UNIT, fc->dm[0].size, fc->dm[1].used * DM_UNIT,
			   fc->dm[1].size, fc->dm[2].used * DM_UNIT, fc->dm[2].size,
			   fc->dm[3].used * DM_UNIT, fc->dm[3].size);
		seq_printf(m, "%srx dma %d: cfg %x irq %x mask %x bd %x, fap irq mask %08x\n", p,
			   RX_IUDMA, __raw_readl(dma + 0x200 + RX_IUDMA * 0x10),
			   __raw_readl(dma + 0x204 + RX_IUDMA * 0x10),
			   __raw_readl(dma + 0x208 + RX_IUDMA * 0x10),
			   __raw_readl(dma + 0x404 + RX_IUDMA * 0x10),
			   __raw_readl(perf + (fc->id ? 0x1828 : 0x1838)));
		seq_printf(m, "%sirqs %lu mailbox %lu hostif %lu drained %lu\n", p, fc->st_irqs,
			   fc->st_mbox, fc->st_hostif, fc->st_drain);
	}
	return 0;
}

static int flows_show(struct seq_file *m, void *v)
{
	static const char *const reg[] = { "dsp", "psm", "qsm", "hp" };
	struct fap_core *fc;
	int i;

	seq_puts(m, "idx proto src -> dst nat hits bytes idle_s state encap port l2 in out\n");
	rcu_read_lock();
	for_each_core(fc)
	for (i = 0; i < FAPF_MAX; i++) {
		struct ft_ent *e = &fc->ft_tab[i];

		if (e->state != FT_ACTIVE)
			continue;
		seq_printf(m, "%d %s %pI4h:%u -> %pI4h:%u %s %pI4h:%u %u %u %u %s %s%s%s p%u l2 %u %s %s\n",
			   fc->id * FAPF_MAX + i,
			   e->proto == IPPROTO_TCP ? "tcp" : "udp", &e->sip, e->sport, &e->dip,
			   e->dport, e->snat ? "snat" : "dnat", &e->nip, e->nport,
			   SD(FLOW_HITS(i)), SD(FLOW_BYTES(i)),
			   jiffies_to_msecs(jiffies - e->lastused) / 1000, reg[e->st_h >> 29],
			   e->encap & 1 ? "pppoe-in " : "", e->encap & 2 ? "pppoe-out " : "",
			   e->encap >> 4 ? "vlan-out" : (e->encap & 3 ? "" : "-"), e->iport, e->rx_l2,
			   ifname_of(e->iif), ifname_of(e->oif));
	}
	{
		struct up_ent *u;
		int b;

		/* flows that enter by Wi-Fi: forwarded by up_hook, listed after the FAP's */
		hash_for_each_rcu(up_hash, b, u, node)
			seq_printf(m, "%d %s %pI4h:%u -> %pI4h:%u %s %pI4h:%u %lu %lu %u host %sp0 l2 14 %s %s\n",
				   2 * FAPF_MAX + b, u->proto == IPPROTO_TCP ? "tcp" : "udp", &u->sip,
				   u->sport, &u->dip, u->dport, u->snat ? "snat" : "dnat", &u->nip,
				   u->nport, u->pkts, u->bytes,
				   jiffies_to_msecs(jiffies - u->lastused) / 1000,
				   u->ppp ? "pppoe-out " : "- ", ifname_of(u->iif), ifname_of(u->oif));
	}
	rcu_read_unlock();
	return 0;
}

/* ------------------------------------------------------------------ data path setup */
static int rx_setup(struct fap_core *fc)
{
	void __iomem *ringp;
	int i;

	fc->rxbufs = kcalloc(rx_bds, sizeof(void *), GFP_KERNEL);
	fc->sentinel = kmalloc(0x800, GFP_KERNEL);
	if (!fc->rxbufs || !fc->sentinel)
		return -ENOMEM;

	/* BD ring (+1 sentinel) in FAP PSM, like bcmPktDma_EthAllocRxBds */
	fc->rx_ring = psm_alloc(fc, (rx_bds + 1) * 8);
	if (!fc->rx_ring)
		return -ENOMEM;
	ringp = (void __iomem *)fc->rx_ring;
	for (i = 0; i < (rx_bds + 1) * 2; i++)
		__raw_writel(0, ringp + i * 4);
	dma_sync_single_for_device(dma_dev, virt_to_phys(fc->sentinel), 0x800, DMA_BIDIRECTIONAL);
	__raw_writel(0x06009000, ringp + rx_bds * 8);          /* len 0x600, OWN|WRAP */
	__raw_writel(virt_to_phys(fc->sentinel) + 0xd0, ringp + rx_bds * 8 + 4);

	/* the rx channel of our pair (stock setup_rxdma_channel) */
	__raw_writel(1u << RX_IUDMA, dma + 0x34);
	__raw_writel(0, dma + 0x34);
	__raw_writel(0, dma + 0x200 + RX_IUDMA * 0x10);
	__raw_writel(8, dma + 0x200 + RX_IUDMA * 0x10 + 0xc);  /* max burst */
	__raw_writel(7, dma + 0x200 + RX_IUDMA * 0x10 + 4);
	__raw_writel(7, dma + 0x200 + RX_IUDMA * 0x10 + 8);
	for (i = 0; i < 4; i++)
		__raw_writel(0, dma + 0x400 + RX_IUDMA * 0x10 + i * 4);
	__raw_writel(fc->rx_ring & 0x1fffffff, dma + 0x400 + RX_IUDMA * 0x10);

	if (fap_cmd(fc, 9, (rx_bds << 16) | (LCHAN << 8) | 4, 0x80002000 + (fc->rx_ring & 0xffff),
		    CKSEG1ADDR(ENETSW_DMA_PHYS + 0x200 + RX_IUDMA * 0x10)))
		return -EIO;
	msleep(20);

	/* buffers on q16 {chan, data}; the slot index lives in the unused headroom word 0 */
	for (i = 0; i < rx_bds; i++) {
		int t;

		fc->rxbufs[i] = netdev_alloc_frag(RXBUF_SIZE);
		if (!fc->rxbufs[i])
			return -ENOMEM;
		*(u32 *)fc->rxbufs[i] = i;
		rx_buf_to_dev(fc->rxbufs[i]);
		for (t = 0; !(__raw_readl(fc->regs + DQM_FREE(Q_FREEBUF)) & 0x3fff); t++) {
			if (t > 1000) {
				pr_err("fap: FAP does not take rx buffers (%d/%d)\n", i, rx_bds);
				fc->keep_bufs = true;
				return -EIO;
			}
			udelay(10);
		}
		__raw_writel(LCHAN, fc->regs + DQM_DATA(Q_FREEBUF, 0));
		__raw_writel((u32)fc->rxbufs[i] + RXBUF_DATA, fc->regs + DQM_DATA(Q_FREEBUF, 1));
	}
	msleep(20);
	return fap_cmd(fc, 8, 0, LCHAN, 0) ? -EIO : 0;              /* rx enable */
}

static int tx_setup(struct fap_core *fc)
{
	void __iomem *ringp;
	int i;

	fc->tx_ring = psm_alloc(fc, TX_BDS * 8);
	if (!fc->tx_ring)
		return -ENOMEM;
	ringp = (void __iomem *)fc->tx_ring;
	for (i = 0; i < TX_BDS * 2; i++)
		__raw_writel(0, ringp + i * 4);
	__raw_writel(1u << TX_IUDMA, dma + 0x34);
	__raw_writel(0, dma + 0x34);
	for (i = 0; i < 4; i++)
		__raw_writel(0, dma + 0x400 + TX_IUDMA * 0x10 + i * 4);
	__raw_writel(0, dma + 0x200 + TX_IUDMA * 0x10);
	__raw_writel(8, dma + 0x200 + TX_IUDMA * 0x10 + 0xc);
	__raw_writel(0, dma + 0x200 + TX_IUDMA * 0x10 + 8);
	__raw_writel(fc->tx_ring & 0x1fffffff, dma + 0x400 + TX_IUDMA * 0x10);

	if (fap_cmd(fc, 9, (TX_BDS << 16) | (LCHAN << 8) | 5, 0x80002000 + (fc->tx_ring & 0xffff),
		    CKSEG1ADDR(ENETSW_DMA_PHYS + 0x200 + TX_IUDMA * 0x10)))
		return -EIO;
	msleep(20);
	if (fap_cmd(fc, 8, 2, LCHAN, 0))                            /* tx enable */
		return -EIO;
	msleep(20);
	/* per-priority tx drop thresholds (BPM cmd 0x15); default 0 drops every frame */
	return fap_cmd(fc, 0x12, 0x15, (LCHAN << 24) | (txthr & 0xffff),
		       ((txthr & 0xffff) << 16) | (txthr & 0xffff)) ? -EIO : 0;
}

static void napi_dev_free(struct fap_core *fc)
{
	netif_napi_del(&fc->napi);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
	free_netdev(fc->napi_dev);
#endif
	fc->napi_dev = NULL;
}

static int irq_setup(struct fap_core *fc)
{
	struct device_node *np;
	struct of_phandle_args a = { .args_count = 1, .args = { 24 + fc->id } };
	int ret;

	np = of_find_compatible_node(NULL, NULL, "brcm,bcm6345-l1-intc");
	if (!np)
		return -ENODEV;
	a.np = np;
	fc->irq = irq_create_of_mapping(&a);
	of_node_put(np);
	if (!fc->irq)
		return -EINVAL;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
	fc->napi_dev = alloc_netdev_dummy(0);
	if (!fc->napi_dev)
		return -ENOMEM;
	netif_napi_add(fc->napi_dev, &fc->napi, fap_poll);
#else
	fc->napi_dev = &fc->napi_dev_s;
	init_dummy_netdev(fc->napi_dev);
	netif_napi_add(fc->napi_dev, &fc->napi, fap_poll, NAPI_POLL_WEIGHT);
#endif
	napi_enable(&fc->napi);
	ret = request_irq(fc->irq, fap_isr, 0, fc->id ? "fap1" : "fap", fc);
	if (ret) {
		napi_disable(&fc->napi);
		napi_dev_free(fc);
		return ret;
	}
	/* DQM: exactly our queues; 0x81c bits make 0x818 latch per event (else irq storm) */
	__raw_writel(__raw_readl(fc->regs + DQM_IRQ_MODE) | IRQ_QMASK, fc->regs + DQM_IRQ_MODE);
	__raw_writel(IRQ_QMASK, fc->regs + DQM_IRQ_STAT);
	__raw_writel(IRQ_QMASK, fc->regs + DQM_IRQ_MASK);
	fc->irq_on = true;
	irqmask_update(fc, 0, IRQ_DQM | IRQ_MBOX);
	return 0;
}

static void irq_teardown(struct fap_core *fc)
{
	if (!fc->irq_on)
		return;
	irqmask_update(fc, IRQ_DQM | IRQ_MBOX, 0);
	__raw_writel(0, fc->regs + DQM_IRQ_MASK);
	fc->irq_on = false;
	free_irq(fc->irq, fc);
	napi_disable(&fc->napi);
	napi_dev_free(fc);
}

/* ------------------------------------------------------------------ boot */
static int fap_boot(struct fap_core *fc, const struct firmware *fwi)
{
	static const struct { u32 off, old, new; } patch[] = {
		/* L2 parser skips the untyped ext-switch tag like a VLAN tag (ori a3,zero,0x88a8) */
		{ 0xfa74, 0x340788a8, 0x34070000 },
		/* forwarded BD status 0xe300 -> 0xe100: OpenWrt tags come from our cmd list */
		{ 0xfd48, 0x2405e300, 0x2405e100 },
		{ 0x10e40, 0x34a5e300, 0x34a5e100 },
		/* forwarded frames shorter than 60 (64 on the dphy 2 path) are padded up to that
		 * length. Stock counts on the hardware adding the switch tag AFTER that; our tags are
		 * already inside the frame (6 B 8874 + 4 B ext tag behind the cascade), so a padded
		 * 60 B frame is 54 B once the switch strips its tag: a runt, dropped at the IMP port
		 * (p08 RxUndersizePkts). That ate every pure TCP ACK (40 B IP) -> Windows downloads
		 * at < 1 Mbit/s (Linux ACKs carry timestamps, 52 B, and passed). Pad to +10 instead. */
		{ 0xfd30, 0x2f24003c, 0x2f240046 },     /* sltiu a0,t9,60 -> 70 */
		{ 0x10960, 0x2419003c, 0x24190046 },    /* li t9,60 -> 70 */
		{ 0x10e24, 0x2f240040, 0x2f24004a },    /* sltiu a0,t9,64 -> 74 */
		{ 0x11030, 0x24190040, 0x2419004a },    /* li t9,64 -> 74 */
	};
	void __iomem *smisb = (void __iomem *)BMIPS_SMISB;
	u32 v;
	int i;

	/* reset: hold the 4KE, soft reset with clock + power on (power-down not needed) */
	if ((__raw_readl(perf + PERF_CLKCTL) & fap_clk_en[fc->id]) &&
	    (__raw_readl(perf + PERF_SOFTRST) & fap_soft_rst[fc->id]) &&
	    !(__raw_readl(perf + MISC_PWR) & 0x800))
		fw(fc, F_4KE_CTRL, fr(fc, F_4KE_CTRL) | 1);
	__raw_writel(__raw_readl(perf + MISC_PWR) & ~0x800, perf + MISC_PWR);
	__raw_writel(__raw_readl(perf + PERF_0xAC) | 0x8800, perf + PERF_0xAC);
	__raw_writel(__raw_readl(perf + PERF_CLKCTL) | fap_clk_en[fc->id], perf + PERF_CLKCTL);
	__raw_writel(0x10c00001, smisb);
	v = __raw_readl(perf + PERF_SOFTRST) & ~fap_soft_rst[fc->id];
	__raw_writel(v, perf + PERF_SOFTRST);
	msleep(20);
	__raw_writel(v | fap_soft_rst[fc->id], perf + PERF_SOFTRST);
	fw(fc, F_4KE_CTRL, fr(fc, F_4KE_CTRL) | 1);

	/* image (bss already zero), magic, patches */
	memcpy((void *)fc->blk, fwi->data, fwi->size);
	*(u32 *)(fc->blk + 0x480) = 0x4200001f;
	for (i = 0; i < ARRAY_SIZE(patch); i++) {
		u32 *ins = (u32 *)(fc->blk + patch[i].off);

		if (*ins != patch[i].old) {
			pr_err("fap: unexpected firmware (0x%x = %08x) - only the O2 VG-8054u v2 fap4ke_image.bin is supported\n",
			       patch[i].off, *ins);
			return -EINVAL;
		}
		*ins = patch[i].new;
	}
	if (fc->lch != LCHAN) {
		/* the firmware knows channels 0 and 1 only and takes its rx interrupt from that
		 * index (SoC mask bit 2 << index). Keep index 1 and move the bit to our pair:
		 * "li reg,2" in irq register / disable / enable / unregister */
		static const u16 off[] = { 0xce0, 0x10bc, 0x1330, 0x15a4 };

		for (i = 0; i < ARRAY_SIZE(off); i++) {
			u32 *ins = (u32 *)(fc->blk + off[i]);

			if ((*ins & 0xffe0ffff) != 0x24000002)
				return -EINVAL;
			*ins = (*ins & 0xffff0000) | (1u << fc->lch);
		}
	}
	flush_icache_range(fc->blk, fc->blk + BLK_SIZE);

	__raw_writel(fc->blk_unc + OFF_SDRAM, fc->psm + 0x5108);       /* shared sdram for the FAP */

	/* address windows: FAP 0x00000000 and 0x1fc00000 (reset vector) -> our block */
	v = ~((BLK_SIZE - 1) | 0xa0000000);
	fw(fc, F_WIN0_MASK, v);
	fw(fc, F_WIN0_VIRT, 0);
	fw(fc, F_WIN0_PHYS, fc->blk_unc & 0x1fffffff);
	fw(fc, F_WIN1_MASK, v);
	fw(fc, F_WIN1_VIRT, 0x1fc00000);
	fw(fc, F_WIN1_PHYS, fc->blk_unc & 0x1fffffff);

	/* irq block (fapIrq_init) + mailbox (fapMailBox_hostInit); host side stays masked */
	fw(fc, F_IRQ_MASK, 0);
	fw(fc, F_IRQ_MASK2, 0);
	fw(fc, F_IRQ_CLR, 0xffff9);
	fw(fc, F_IRQ_CLR, 4);
	fw(fc, F_IRQ_MASK2, fr(fc, F_IRQ_MASK2) | 4);   /* gates the host-side mailbox flag */

	/* stock fapDrv_construct: GSO buffer + TM queue storage */
	dma_sync_single_for_device(dma_dev, virt_to_phys(fc->gso_buf), GSO_SIZE, DMA_BIDIRECTIONAL);
	dma_sync_single_for_device(dma_dev, virt_to_phys(fc->tm_buf), TM_SIZE, DMA_BIDIRECTIONAL);
	SD(0x11098) = CKSEG1ADDR(virt_to_phys(fc->gso_buf));
	SD(0x1109c) = CKSEG1ADDR(virt_to_phys(fc->tm_buf));

	/* leftovers of a previous run (all survive the soft reset) */
	dqm_flush_all(fc);
	fap_quiesce_irqs(fc);

	/* mailbox is polled by the timer until our irq is up */
	timer_setup(&fc->wd_timer, wd_fn, 0);
	fc->timer_on = true;
	mod_timer(&fc->wd_timer, jiffies + 1);

	/* go: the reset stub writes C0FFEE and enters FAP_ENTRY from mbox_out */
	fw(fc, F_MBOX_IN, 0);
	fw(fc, F_MBOX_OUT, FAP_ENTRY);
	fw(fc, F_4KE_CTRL, fr(fc, F_4KE_CTRL) & ~1);
	for (i = 0; i < 150 && SD(SD_STATUS) != 0xfabf; i++)
		msleep(20);
	if (SD(SD_STATUS) != 0xfabf) {
		pr_err("fap: FAP boot stuck at status 0x%04x\n", SD(SD_STATUS));
		return -EIO;
	}
	fc->booted = true;
	fc->ka_last = jiffies;

	/* stock post-enable: PSM managed-memory pointer */
	__raw_writel(fap_psm_phys[fc->id] + 0x650 + 0xa0000000, fc->psm + 0x346c);
	__raw_writel(0, fc->psm + 0x50c8);
	for (i = 0; i < 32; i++)
		fc->q_depth[i] = __raw_readl(fc->regs + DQM_CFG(i, 2)) >> 16;
	return fap_cmd(fc, 0x16, 0, 0, 0) ? -EIO : 0;               /* traffic manager off */
}

/* testing the fallback: echo <core> > /sys/module/fap/parameters/kill stops that core's CPU;
 * the watchdog has to notice and take over */
static int kill_set(const char *val, const struct kernel_param *kp)
{
	unsigned int n;

	if (kstrtouint(val, 0, &n) || n >= ncores || !path_on)
		return -EINVAL;
	fw(&core[n], F_4KE_CTRL, fr(&core[n], F_4KE_CTRL) | 1);
	return 0;
}
static const struct kernel_param_ops kill_ops = { .set = kill_set };
module_param_cb(kill, &kill_ops, NULL, 0200);

/* ------------------------------------------------------------------ start / stop */
static void core_stop(struct fap_core *fc)
{
	int t, i;

	if (fc->steering)
		steer(fc, false);
	/* let the FAP finish its commands (flow deactivations) while q30 stays drained; NO
	 * rx/tx-disable commands (they leave state behind that the next start trips over) */
	if (fc->booted && !fc->dead) {
		for (t = 0; t < 500; t++) {
			hostif_drain(fc);
			if ((__raw_readl(fc->regs + DQM_FREE(Q_CMD)) & 0x3fff) >= fc->q_depth[Q_CMD])
				break;
			usleep_range(1000, 2000);
		}
	}
	if (fc->timer_on) {
		del_timer_sync(&fc->wd_timer);
		fc->timer_on = false;
	}
	irq_teardown(fc);
	fap_hold_reset(fc);
	fap_quiesce_irqs(fc);
	if (dqm_flush_all(fc))
		fc->keep_bufs = true;           /* q16 may still point at our buffers */
	if (fc->rxbufs) {
		if (!fc->keep_bufs) {
			for (i = 0; i < rx_bds; i++)
				if (fc->rxbufs[i])
					skb_free_frag(fc->rxbufs[i]);
		} else {
			pr_warn("fap: FAP%d: keeping rx buffers allocated (FAP queues not empty)\n",
				fc->id);
		}
		kfree(fc->rxbufs);
		fc->rxbufs = NULL;
	}
	if (!fc->keep_bufs)
		kfree(fc->sentinel);
	fc->sentinel = NULL;
}

static void core_free(struct fap_core *fc)
{
	dm_exit(fc);
	kvfree(fc->ft_tab);
	kfree(fc->gso_buf);
	kfree(fc->tm_buf);
	if (fc->blk)
		free_pages(fc->blk, BLK_ORDER);
	if (fc->qsm)
		iounmap(fc->qsm);
	if (fc->psm)
		iounmap(fc->psm);
	if (fc->regs)
		iounmap(fc->regs);
	memset(fc, 0, sizeof(*fc));
}

static int core_start(struct fap_core *fc, int id, int pair, const struct firmware *fwi)
{
	int ret;

	fc->id = id;
	fc->lch = pair;
	fc->keepalive = 1;
	spin_lock_init(&fc->irqmask_lock);
	spin_lock_init(&fc->cmd_lock);
	spin_lock_init(&fc->mbox_lock);
	spin_lock_init(&fc->hostif_lock);
	fc->regs = ioremap(fap_reg_phys[id], 0x1000);
	fc->psm = ioremap(fap_psm_phys[id], 0x8000);
	fc->qsm = ioremap(fap_qsm_phys[id], 0x10000);
	fc->blk = __get_free_pages(GFP_KERNEL | __GFP_ZERO | __GFP_NOWARN, BLK_ORDER);
	fc->gso_buf = kmalloc(GSO_SIZE, GFP_KERNEL | __GFP_NOWARN);
	fc->tm_buf = kmalloc(TM_SIZE, GFP_KERNEL | __GFP_NOWARN);
	fc->ft_tab = kvcalloc(FAPF_MAX, sizeof(*fc->ft_tab), GFP_KERNEL);
	if (!fc->regs || !fc->psm || !fc->qsm || !fc->blk || !fc->gso_buf || !fc->tm_buf ||
	    !fc->ft_tab || (virt_to_phys((void *)fc->blk) & (BLK_SIZE - 1))) {
		pr_err("fap: FAP%d: out of memory / contiguous memory (try: echo 1 > /proc/sys/vm/compact_memory)\n",
		       id);
		ret = -ENOMEM;
		goto err;
	}
	fc->blk_unc = CKSEG1ADDR(virt_to_phys((void *)fc->blk));
	ft_init_tables(fc);
	ret = dm_init(fc);
	if (!ret)
		ret = fap_boot(fc, fwi);
	if (!ret)
		ret = rx_setup(fc);
	if (!ret)
		ret = tx_setup(fc);
	if (!ret)
		ret = irq_setup(fc);
	if (!ret)
		return 0;
	core_stop(fc);
err:
	core_free(fc);
	return ret;
}

/* Two cores share the work by direction. The switch runs one CPU queue by default (page 0x30
 * reg 0x80 = 0); with four (0x0c) the priority -> queue map of the ingress port applies
 * (reg 0x50 + 2 * port, 2 bits per priority): everything from the WAN port goes to queue 1. */
static u8 sw_txq;
static void sw_split(bool on)
{
	if (on)
		sw_txq = __raw_readb(robo + 0x3080);
	__raw_writeb(on ? sw_txq | 0x0c : sw_txq, robo + 0x3080);
	__raw_writew(on ? 0x5555 : 0, robo + 0x3050 + 2 * wan_port);
}

static void fap_teardown(void)
{
	struct fap_core *fc;

	if (proc_dir) {
		proc_remove(proc_dir);
		proc_dir = NULL;
	}
	promote_stop();
	cancel_work_sync(&ft_flush_work);
	ft_unhook();
	for_each_core(fc)
		if (fc->steering)
			steer(fc, false);
	if (ncores > 1)
		sw_split(false);
	path_on = false;
	for_each_core(fc)
		core_stop(fc);
}

static void fap_unmap(void)
{
	struct fap_core *fc;

	for_each_core(fc)
		core_free(fc);
	ncores = 0;
	if (robo)
		iounmap(robo);
	if (dma)
		iounmap(dma);
	if (perf)
		iounmap(perf);
	if (ndev)
		dev_put(ndev);
}

static int __init fap_init(void)
{
	const struct firmware *fwi;
	struct fap_core *fc;
	int ret;

	if (fap < 0 || fap > 1 || lch < 1 || lch > 2 || cores < 1 || cores > 2)
		return -EINVAL;
	ndev = dev_get_by_name(&init_net, ifname);      /* reference held until fap_unmap */
	if (!ndev)
		return -ENODEV;
	dma_dev = ndev->dev.parent;

	ret = request_firmware(&fwi, FW_NAME, NULL);
	if (ret) {
		pr_err("fap: /lib/firmware/%s missing (%d)\n", FW_NAME, ret);
		goto err_map;
	}
	ret = -EINVAL;
	if (fwi->size > OFF_PRINTBUF)
		goto err_fw;
	perf = ioremap(PERF_PHYS, 0x2000);
	dma = ioremap(ENETSW_DMA_PHYS, 0x800);
	robo = ioremap(ROBO_PHYS, 0x8000);
	ret = -ENOMEM;
	if (!perf || !dma || !robo)
		goto err_fw;
	hash_init(ft_hash);

	if (cores == 2) {
		ret = core_start(&core[0], 0, 1, fwi);
		if (ret)
			goto err_fw;
		ncores = 1;
		if (!core_start(&core[1], 1, 2, fwi))
			ncores = 2;
		else
			pr_warn("fap: FAP1 did not start - running on FAP0 alone\n");
	} else {
		ret = core_start(&core[0], fap, lch, fwi);
		if (ret)
			goto err_fw;
		ncores = 1;
	}
	release_firmware(fwi);
	fwi = NULL;

	ft_hook();
	if (ncores > 1) {
		struct net_device *w = dev_get_by_name(&init_net, wanif);
		int x;

		if (!w || ft_port(w, &wan_port, &x) || x >= 0) {
			pr_warn("fap: %s is not a port of the internal switch - running on FAP0 alone\n",
				wanif);
			core_stop(&core[1]);
			core_free(&core[1]);
			ncores = 1;
		}
		if (w)
			dev_put(w);
	}
	if (ncores > 1) {
		sw_split(true);
		core[0].rxq = 2;
		core[1].rxq = 1;
	} else {
		core[0].rxq = cores == 2 ? 1 : rxq;
	}
	for_each_core(fc)
		steer(fc, true);
	path_on = true;
	promote_start();
	if (cpause)
		cascade_pause(true);

	register_netdevice_notifier(&wl_nb);
	proc_dir = proc_mkdir("fap", NULL);
	if (proc_dir) {
		proc_create_single("stats", 0444, proc_dir, stats_show);
		proc_create_single("flows", 0444, proc_dir, flows_show);
	}
	for_each_core(fc)
		pr_info("fap: FAP%d running on switch DMA pair %d, queues %x\n", fc->id, fc->lch,
			fc->rxq);
	pr_info("fap: %d rx buffers and %d flows per core, zero-copy >= %d B (fw4 reload to enable offload)\n",
		rx_bds, FAPF_MAX, copybreak);
	return 0;

err_fw:
	release_firmware(fwi);
err_map:
	fap_unmap();
	return ret;
}

static void __exit fap_exit(void)
{
	unsigned long rx = core[0].st_rx + core[1].st_rx;

	if (cpause && cpause_links)
		cascade_pause(false);
	fap_teardown();
	unregister_netdevice_notifier(&wl_nb);
	wl_drop_dev(NULL);
	up_flush();
	fap_unmap();
	pr_info("fap: stopped (%lu flows offloaded, %lu frames to Linux)\n", st_add, rx);
}

module_init(fap_init);
module_exit(fap_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("BCM63268 FAP hardware flow offload");
