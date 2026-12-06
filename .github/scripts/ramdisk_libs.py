#!/usr/bin/env python3
"""检查 TWRP ramdisk 里可执行文件的动态库依赖是否齐全。

用法: ramdisk_libs.py <ramdisk.cpio> [入口1 入口2 ...]

不传入口时默认检查 system/bin/recovery、system/bin/twrp、system/bin/fastbootd。

为什么要这个：第 4 轮编出来的 TWRP，boot.img 里东西看着都在，
但 recovery 一启动就 `CANNOT LINK EXECUTABLE ... library "libresetprop.so" not found`
→ init 每 5 秒重启一次，界面永远出不来。
只看「文件在不在」是不够的，必须沿着 DT_NEEDED 做传递闭包。

退出码: 0 = 依赖齐全；1 = 有缺失（会逐条打印）。
"""
import sys
import struct
import collections

MAGIC_NEWC = (b"070701", b"070702")
ALIGN4 = lambda n: (n + 3) // 4 * 4


def parse_cpio(data):
    """返回 {路径: (大小, 内容起始偏移)}"""
    files = {}
    off = 0
    while off + 110 <= len(data):
        if data[off:off + 6] not in MAGIC_NEWC:
            break
        hdr = lambda i: int(data[off + 6 + i * 8: off + 6 + i * 8 + 8], 16)
        filesize = hdr(6)
        namesize = hdr(11)
        name = data[off + 110: off + 110 + namesize - 1].decode("utf-8", "replace")
        bo = ALIGN4(off + 110 + namesize)
        files[name] = (filesize, bo)
        off = ALIGN4(bo + filesize)
        if name == "TRAILER!!!":
            break
    return files


def elf_needed(blob):
    """读 ELF64 的 DT_NEEDED，返回库名列表。非 ELF 或 32 位返回空。"""
    if blob[:4] != b"\x7fELF" or len(blob) < 64:
        return []
    if blob[4] != 2:          # 只处理 ELF64（ramdisk 里全是 64 位）
        return []
    e_phoff = struct.unpack("<Q", blob[0x20:0x28])[0]
    e_phentsize = struct.unpack("<H", blob[0x36:0x38])[0]
    e_phnum = struct.unpack("<H", blob[0x38:0x3A])[0]
    dyn = None
    for i in range(e_phnum):
        p = e_phoff + i * e_phentsize
        if p + 56 > len(blob):
            break
        if struct.unpack("<I", blob[p:p + 4])[0] == 2:       # PT_DYNAMIC
            dyn = (struct.unpack("<Q", blob[p + 0x08:p + 0x10])[0],
                   struct.unpack("<Q", blob[p + 0x20:p + 0x28])[0])
    if not dyn:
        return []
    doff, dsz = dyn
    entries = []
    for x in range(doff, min(doff + dsz, len(blob)), 16):
        if x + 16 > len(blob):
            break
        tag, val = struct.unpack("<QQ", blob[x:x + 16])
        if tag == 0:            # DT_NULL
            break
        entries.append((tag, val))
    strtab = [v for t, v in entries if t == 5]                # DT_STRTAB
    if not strtab:
        return []
    base = strtab[0]
    out = []
    for tag, val in entries:
        if tag != 1:            # DT_NEEDED
            continue
        s = base + val
        if s >= len(blob):
            continue
        e = blob.find(b"\x00", s)
        if e < 0:
            continue
        out.append(blob[s:e].decode("utf-8", "replace"))
    return out


def main():
    if len(sys.argv) < 2:
        print("用法: ramdisk_libs.py <ramdisk.cpio> [入口...]", file=sys.stderr)
        return 2
    data = open(sys.argv[1], "rb").read()
    files = parse_cpio(data)
    entries = sys.argv[2:] or ["system/bin/recovery", "system/bin/twrp",
                               "system/bin/fastbootd"]
    print("cpio 条目: %d" % len(files))

    by_basename = collections.defaultdict(list)
    for path in files:
        by_basename[path.split("/")[-1]].append(path)

    missing = collections.OrderedDict()
    seen = set()
    queue = list(entries)
    checked = 0
    while queue:
        cur = queue.pop()
        if cur in seen:
            continue
        seen.add(cur)
        if cur not in files:
            missing.setdefault(cur, []).append("(入口本身不存在)")
            continue
        size, bo = files[cur]
        checked += 1
        for lib in elf_needed(data[bo:bo + size]):
            if lib in by_basename:
                queue.append(by_basename[lib][0])
            else:
                missing.setdefault(lib, []).append(cur)

    print("已解析 ELF: %d 个" % checked)
    if missing:
        print("!!   以下动态库在 ramdisk 里找不到：")
        for lib, who in missing.items():
            print("!!     %-40s 被 %s 需要" % (lib, ", ".join(sorted(set(who)))))
        return 1
    print("OK   三个入口的依赖闭包完整（含传递依赖）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
