#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <common.h>
#include <kputils.h>
#include <hook.h>

KPM_NAME("susfs-lite");
KPM_VERSION("0.8.0");
KPM_LICENSE("GPL");
KPM_AUTHOR("noah");
KPM_DESCRIPTION("Universal 4.19/5.10/6.1 mount, map, and file cloaking");

#define HIDE_UID_MIN 10000
#define DBG_LIMIT 100
#define MAX_CUSTOM_PATHS 32
#define MAX_PATH_LEN 128

struct kp_seq_file {
	char *buf;
	unsigned long size;
	unsigned long from;
	unsigned long count;
};

static const char *sus_paths[] = {
	"/data/adb",
	"/adb/modules",
	"/adb/ap",
	"/adb/ksu",
	"/adb/magisk",
	"/.magisk",
	"/.ksu",
	"/data/misc/ksu",
	"/data/misc/ap",
	"/sbin/su",
	"/system/bin/su",
	"/system/xbin/su",
	"/vendor/bin/su",
	"zygisk",
	"zygisk_vector",
	"libvector",
	"libzygisk",
	"lsposed",
	"liblspd",
	"riru",
	"xposed",
	NULL,
};

static char custom_paths[MAX_CUSTOM_PATHS][MAX_PATH_LEN];
static int custom_paths_count = 0;
static int dbg_left = DBG_LIMIT;

static unsigned long sym_show_mountinfo;
static unsigned long sym_show_vfsmnt;
static unsigned long sym_show_map_vma;
static unsigned long sym_do_faccessat;
static unsigned long sym_do_sys_open;
static unsigned long sym_do_sys_openat2;
static unsigned long sym_vfs_statx;

static inline unsigned long my_strlen(const char *s)
{
	volatile const char *p = s;
	unsigned long len = 0;
	if (!s)
		return 0;
	while (*p++)
		len++;
	return len;
}

static inline int my_strncmp(const char *s1, const char *s2, unsigned long n)
{
	volatile const char *p1 = s1;
	volatile const char *p2 = s2;
	unsigned long i;
	for (i = 0; i < n; i++) {
		if (p1[i] != p2[i] || !p1[i] || !p2[i])
			return (unsigned char)p1[i] - (unsigned char)p2[i];
	}
	return 0;
}

static inline void my_strncpy(char *dst, const char *src, unsigned long n)
{
	volatile char *d = dst;
	volatile const char *s = src;
	unsigned long i;
	if (!dst || !src || !n)
		return;
	for (i = 0; i < n - 1 && s[i]; i++)
		d[i] = s[i];
	d[i] = 0;
}

static int has_substr(const char *s, unsigned long slen, const char *pat)
{
	unsigned long plen, i, j;

	if (!s || !pat)
		return 0;
	plen = my_strlen(pat);
	if (!plen || slen < plen)
		return 0;

	for (i = 0; i + plen <= slen; i++) {
		for (j = 0; j < plen; j++) {
			if (s[i + j] != pat[j])
				break;
		}
		if (j == plen)
			return 1;
	}
	return 0;
}

static int path_matches_pattern(const char *path, unsigned long path_len, const char *pat)
{
	unsigned long plen;
	unsigned long j;

	if (!path || !pat)
		return 0;

	plen = my_strlen(pat);
	if (!plen)
		return 0;

	if (pat[0] == 0x2f) {
		if (path_len < plen)
			return 0;
		for (j = 0; j < plen; j++) {
			if (path[j] != pat[j])
				return 0;
		}
		if (path[plen] == 0 || path[plen] == 0x2f)
			return 1;
	} else {
		if (has_substr(path, path_len, pat))
			return 1;
	}
	return 0;
}

static int line_is_sus(const char *s, unsigned long len)
{
	int i;

	for (i = 0; sus_paths[i]; i++) {
		if (has_substr(s, len, sus_paths[i]))
			return 1;
	}

	for (i = 0; i < custom_paths_count; i++) {
		if (has_substr(s, len, custom_paths[i]))
			return 1;
	}

	return 0;
}

static int path_is_sus(const char *path)
{
	unsigned long path_len;
	int i;

	if (!path)
		return 0;

	path_len = my_strlen(path);

	for (i = 0; sus_paths[i]; i++) {
		if (path_matches_pattern(path, path_len, sus_paths[i]))
			return 1;
	}

	for (i = 0; i < custom_paths_count; i++) {
		if (path_matches_pattern(path, path_len, custom_paths[i]))
			return 1;
	}

	return 0;
}

static void filter_last_line(struct kp_seq_file *m)
{
	unsigned long start, end;

	if (!m || !m->buf || m->count < 2)
		return;

	end = m->count;
	if (m->buf[end - 1] == 0x0a)
		end--;
	start = end;
	while (start > 0 && m->buf[start - 1] != 0x0a)
		start--;

	if (start >= end)
		return;
	if (!line_is_sus(m->buf + start, end - start))
		return;

	m->count = start;

	if (dbg_left > 0) {
		dbg_left--;
		printk("susfs-lite: HIDDEN_TEXT uid=%u len=%lu\n",
		       (unsigned int)current_uid(), end - start);
	}
}

static void before_show(hook_fargs2_t *args, void *udata)
{
	(void)args;
	(void)udata;
}

static void after_show(hook_fargs2_t *args, void *udata)
{
	(void)udata;
	if (current_uid() < HIDE_UID_MIN)
		return;
	filter_last_line((struct kp_seq_file *)args->arg0);
}

static int should_cloak_user_path(const char *u_path)
{
	char kpath[256];
	long len;

	if (!u_path)
		return 0;

	len = compat_strncpy_from_user(kpath, (const void *)u_path, sizeof(kpath) - 1);
	if (len <= 0)
		return 0;
	kpath[sizeof(kpath) - 1] = 0;

	if (path_is_sus(kpath)) {
		if (dbg_left > 0) {
			dbg_left--;
			printk("susfs-lite: CLOAKED_FILE uid=%u path=%s\n",
			       (unsigned int)current_uid(), kpath);
		}
		return 1;
	}
	return 0;
}

static void before_faccessat(hook_fargs3_t *args, void *udata)
{
	(void)udata;
	if (current_uid() < HIDE_UID_MIN)
		return;
	if (should_cloak_user_path((const char *)args->arg1)) {
		args->skip_origin = 1;
		args->ret = (uint64_t)-2;
	}
}

static void before_sys_open(hook_fargs4_t *args, void *udata)
{
	(void)udata;
	if (current_uid() < HIDE_UID_MIN)
		return;
	if (should_cloak_user_path((const char *)args->arg1)) {
		args->skip_origin = 1;
		args->ret = (uint64_t)-2;
	}
}

static void before_sys_openat2(hook_fargs3_t *args, void *udata)
{
	(void)udata;
	if (current_uid() < HIDE_UID_MIN)
		return;
	if (should_cloak_user_path((const char *)args->arg1)) {
		args->skip_origin = 1;
		args->ret = (uint64_t)-2;
	}
}

static void before_statx(hook_fargs5_t *args, void *udata)
{
	(void)udata;
	if (current_uid() < HIDE_UID_MIN)
		return;
	if (should_cloak_user_path((const char *)args->arg1)) {
		args->skip_origin = 1;
		args->ret = (uint64_t)-2;
	}
}

static long susfs_ctl0(const char *args, char *__user out_msg, int outlen)
{
	char reply[128];
	reply[0] = 0;

	if (!args)
		return -1;

	if (my_strncmp(args, "add ", 4) == 0) {
		const char *p = args + 4;
		unsigned long len;
		unsigned long i;

		while (*p == 0x20 || *p == 0x09)
			p++;

		len = my_strlen(p);
		while (len > 0 && (p[len - 1] == 0x20 || p[len - 1] == 0x0a || p[len - 1] == 0x0d || p[len - 1] == 0x09))
			len--;

		if (len > 0 && custom_paths_count < MAX_CUSTOM_PATHS) {
			unsigned long copy_len = len < (MAX_PATH_LEN - 1) ? len : (MAX_PATH_LEN - 1);
			for (i = 0; i < copy_len; i++)
				custom_paths[custom_paths_count][i] = p[i];
			custom_paths[custom_paths_count][copy_len] = 0;

			printk("susfs-lite: [CTL] added [%d]: '%s' (len=%lu)\n",
			       custom_paths_count, custom_paths[custom_paths_count], copy_len);
			custom_paths_count++;

			if (out_msg && outlen > 0) {
				my_strncpy(reply, "SUCCESS: added path\n", sizeof(reply));
				compat_copy_to_user(out_msg, reply, my_strlen(reply) + 1);
			}
			return 0;
		}
		return -1;
	} else if (my_strncmp(args, "clear", 5) == 0) {
		custom_paths_count = 0;
		printk("susfs-lite: [CTL] cleared all custom paths\n");
		if (out_msg && outlen > 0) {
			my_strncpy(reply, "SUCCESS: cleared paths\n", sizeof(reply));
			compat_copy_to_user(out_msg, reply, my_strlen(reply) + 1);
		}
		return 0;
	} else if (my_strncmp(args, "list", 4) == 0) {
		int i;
		printk("susfs-lite: [CTL] active custom paths (%d):\n", custom_paths_count);
		for (i = 0; i < custom_paths_count; i++) {
			printk("susfs-lite:   [%d] '%s'\n", i, custom_paths[i]);
		}
		if (out_msg && outlen > 0) {
			my_strncpy(reply, "SUCCESS: paths logged to dmesg\n", sizeof(reply));
			compat_copy_to_user(out_msg, reply, my_strlen(reply) + 1);
		}
		return 0;
	}

	return -1;
}

static long susfs_init(const char *args, const char *event, void *__user reserved)
{
	printk("susfs-lite: init v0.8.0 event=%s\n", event ? event : "null");

	sym_show_mountinfo = kallsyms_lookup_name("show_mountinfo");
	sym_show_vfsmnt    = kallsyms_lookup_name("show_vfsmnt");

	sym_show_map_vma = kallsyms_lookup_name("show_map_vma");
	if (!sym_show_map_vma)
		sym_show_map_vma = kallsyms_lookup_name("show_map");

	sym_do_faccessat = kallsyms_lookup_name("do_faccessat");

	sym_do_sys_open = kallsyms_lookup_name("do_sys_open");
	if (!sym_do_sys_open) {
		sym_do_sys_openat2 = kallsyms_lookup_name("do_sys_openat2");
		if (sym_do_sys_openat2)
			printk("susfs-lite: detected kernel 5.10+/6.1+ (using do_sys_openat2)\n");
	} else {
		printk("susfs-lite: detected kernel 4.14/4.19/5.4 (using do_sys_open)\n");
	}

	sym_vfs_statx = kallsyms_lookup_name("vfs_statx");

	if (sym_show_mountinfo)
		hook_wrap2((void *)sym_show_mountinfo, (void *)before_show, (void *)after_show, NULL);
	if (sym_show_vfsmnt)
		hook_wrap2((void *)sym_show_vfsmnt, (void *)before_show, (void *)after_show, NULL);
	if (sym_show_map_vma)
		hook_wrap2((void *)sym_show_map_vma, (void *)before_show, (void *)after_show, NULL);
	if (sym_do_faccessat)
		hook_wrap3((void *)sym_do_faccessat, (void *)before_faccessat, NULL, NULL);

	if (sym_do_sys_open)
		hook_wrap4((void *)sym_do_sys_open, (void *)before_sys_open, NULL, NULL);
	else if (sym_do_sys_openat2)
		hook_wrap3((void *)sym_do_sys_openat2, (void *)before_sys_openat2, NULL, NULL);

	if (sym_vfs_statx)
		hook_wrap5((void *)sym_vfs_statx, (void *)before_statx, NULL, NULL);

	printk("susfs-lite: init done (universal hooks installed)\n");
	return 0;
}

static long susfs_exit(void *__user reserved)
{
	printk("susfs-lite: exit - unhooking all wrappers\n");

	if (sym_show_mountinfo)
		hook_unwrap((void *)sym_show_mountinfo, (void *)before_show, (void *)after_show);
	if (sym_show_vfsmnt)
		hook_unwrap((void *)sym_show_vfsmnt, (void *)before_show, (void *)after_show);
	if (sym_show_map_vma)
		hook_unwrap((void *)sym_show_map_vma, (void *)before_show, (void *)after_show);
	if (sym_do_faccessat)
		hook_unwrap((void *)sym_do_faccessat, (void *)before_faccessat, NULL);

	if (sym_do_sys_open)
		hook_unwrap((void *)sym_do_sys_open, (void *)before_sys_open, NULL);
	if (sym_do_sys_openat2)
		hook_unwrap((void *)sym_do_sys_openat2, (void *)before_sys_openat2, NULL);

	if (sym_vfs_statx)
		hook_unwrap((void *)sym_vfs_statx, (void *)before_statx, NULL);

	printk("susfs-lite: exit done\n");
	return 0;
}

KPM_INIT(susfs_init);
KPM_CTL0(susfs_ctl0);
KPM_EXIT(susfs_exit);
