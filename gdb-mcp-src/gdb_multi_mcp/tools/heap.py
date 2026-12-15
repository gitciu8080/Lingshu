"""Heap analysis tools for PWN exploitation (pwndbg-style: heap, bins, arena).

Provides semantic understanding of glibc malloc internals:
- Chunk header parsing (prev_size, size, flags, fd/bk)
- Bin linked-list traversal (tcache, fastbin, unsorted, small, large)
- Full heap layout visualization
- Arena and malloc_par inspection
- glibc version detection with safe-linking support
"""

from __future__ import annotations

import re
from typing import Any, Optional

from ..errors import GDBError, InvalidState, ok
from ..mi.channel import MIError
from ..session import SessionState
from . import guarded

# Chunk flag bits (in the size field).
PREV_INUSE = 0x1
IS_MMAPPED = 0x2
NON_MAIN_ARENA = 0x4
SIZE_BITS = PREV_INUSE | IS_MMAPPED | NON_MAIN_ARENA

# Regex for vmmap heap region.
_HEAP_REGION_RE = re.compile(
    r"^\s*(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+).*\[heap\]", re.IGNORECASE
)


def _require_stopped(sess) -> None:
    if sess.state == SessionState.RUNNING:
        raise InvalidState("inferior is running; interrupt first")
    if sess.state == SessionState.EXITED:
        raise InvalidState("inferior has exited; restart or close the session")
    if sess.state == SessionState.IDLE:
        raise InvalidState("no inferior is running; start the program first")


# ------------------------------------------------------------------ #
# Low-level memory helpers
# ------------------------------------------------------------------ #

async def _get_ptr_size(sess) -> int:
    """Return the target pointer size in bytes (4 or 8)."""
    try:
        rec = await sess.channel.command('-data-evaluate-expression "sizeof(void*)"')
        return int(str(rec.results.get("value", "8")).strip())
    except Exception:
        return 8


async def _read_ptr_at(sess, addr: int, ptr_size: int) -> Optional[int]:
    """Read a pointer-sized value at `addr`. Returns None on failure."""
    try:
        rec = await sess.channel.command(
            f"-data-read-memory-bytes {hex(addr)} {ptr_size}"
        )
        mem = (rec.results.get("memory") or [{}])[0]
        contents = mem.get("contents", "")
        if not contents:
            return None
        return int.from_bytes(bytes.fromhex(contents), byteorder="little")
    except Exception:
        return None


async def _read_bytes_at(sess, addr: int, size: int) -> Optional[bytes]:
    """Read `size` raw bytes at `addr`. Returns None on failure."""
    try:
        rec = await sess.channel.command(
            f"-data-read-memory-bytes {hex(addr)} {size}"
        )
        mem = (rec.results.get("memory") or [{}])[0]
        contents = mem.get("contents", "")
        if not contents:
            return None
        return bytes.fromhex(contents)
    except Exception:
        return None


async def _eval_expr(sess, expr: str) -> Optional[int]:
    """Evaluate a GDB expression and return its integer value."""
    safe = expr.replace('"', '\\"')
    try:
        rec = await sess.channel.command(f'-data-evaluate-expression "{safe}"')
        raw = str(rec.results.get("value", "")).split()[0]
        return int(raw, 16) if raw.startswith("0x") else int(raw)
    except Exception:
        return None


# ------------------------------------------------------------------ #
# glibc version detection
# ------------------------------------------------------------------ #

async def _detect_glibc_version(sess) -> tuple[int, int]:
    """Detect the target glibc version. Returns (major, minor), e.g. (2, 35).
    Falls back to (2, 31) if detection fails (conservative: no safe-linking)."""
    # Method 1: call gnu_get_libc_version() if available.
    try:
        rec = await sess.channel.command(
            '-data-evaluate-expression "(char*)gnu_get_libc_version()"'
        )
        val = str(rec.results.get("value", ""))
        # Value looks like: 0x... "2.35"
        m = re.search(r'"(\d+)\.(\d+)', val)
        if m:
            return int(m.group(1)), int(m.group(2))
    except Exception:
        pass

    # Method 2: check for tcache key field (glibc >= 2.32 has safe-linking).
    # If we can read tcache->key without error, it's >= 2.32.
    # This is a heuristic; we default to (2, 31) which means no safe-linking.
    return 2, 31


def _has_safe_linking(version: tuple[int, int]) -> bool:
    """Safe-linking was introduced in glibc 2.32."""
    return version >= (2, 32)


def _has_tcache(version: tuple[int, int]) -> bool:
    """tcache was introduced in glibc 2.26."""
    return version >= (2, 26)


def _decode_safe_link(encoded: int, chunk_addr: int, ptr_size: int) -> int:
    """Decode a safe-linked pointer: real = encoded ^ (chunk_addr >> 12)."""
    if encoded == 0:
        return 0
    return encoded ^ (chunk_addr >> 12)


# ------------------------------------------------------------------ #
# Heap / arena location helpers
# ------------------------------------------------------------------ #

async def _find_heap_base(sess) -> Optional[int]:
    """Find the heap base address via vmmap or sbrk."""
    # Method 1: parse info proc mappings for [heap].
    try:
        await sess.channel.command(
            '-interpreter-exec console "info proc mappings"'
        )
        lines = list(sess.channel.console_buffer)
        sess.channel.console_buffer.clear()
        for line in lines:
            m = _HEAP_REGION_RE.search(line)
            if m:
                return int(m.group(1), 16)
    except MIError:
        sess.channel.console_buffer.clear()

    # Method 2: use sbrk(0) to get current break (top of heap).
    # The heap base is typically the first page-aligned address after brk start.
    # This is less reliable but works as a fallback.
    try:
        rec = await sess.channel.command(
            '-data-evaluate-expression "(void*)sbrk(0)"'
        )
        raw = str(rec.results.get("value", "0")).split()[0]
        sbrk_val = int(raw, 16) if raw.startswith("0x") else int(raw)
        if sbrk_val > 0:
            # Heap base is usually page-aligned below sbrk.
            # We can't easily find the exact base this way; return None.
            return None
    except Exception:
        pass
    return None


async def _find_main_arena(sess, ptr_size: int) -> Optional[int]:
    """Locate main_arena address."""
    # Method 1: direct symbol.
    addr = await _eval_expr(sess, "(void*)&main_arena")
    if addr and addr > 0:
        return addr

    # Method 2: try &main_arena without cast.
    addr = await _eval_expr(sess, "&main_arena")
    if addr and addr > 0:
        return addr

    return None


async def _find_tcache(sess, ptr_size: int) -> Optional[int]:
    """Locate tcache_perthread_struct pointer."""
    # Method 1: direct symbol (glibc >= 2.26).
    addr = await _eval_expr(sess, "(void*)tcache")
    if addr and addr > 0:
        return addr
    return None


# ------------------------------------------------------------------ #
# Chunk parsing
# ------------------------------------------------------------------ #

async def _parse_chunk(sess, addr: int, ptr_size: int) -> Optional[dict[str, Any]]:
    """Parse a malloc_chunk at `addr` (the chunk header start, NOT user data).

    Layout (64-bit):
      offset 0: prev_size (or previous chunk's user data if PREV_INUSE)
      offset 8: size | flags
      offset 16: fd (if freed) / user data (if allocated)
      offset 24: bk (if freed) / user data (if allocated)
    """
    data = await _read_bytes_at(sess, addr, ptr_size * 4)
    if data is None or len(data) < ptr_size * 2:
        return None

    prev_size = int.from_bytes(data[0:ptr_size], byteorder="little")
    size_field = int.from_bytes(data[ptr_size:ptr_size * 2], byteorder="little")

    real_size = size_field & ~SIZE_BITS
    flags = size_field & SIZE_BITS

    chunk: dict[str, Any] = {
        "addr": hex(addr),
        "prev_size": hex(prev_size),
        "size": hex(real_size),
        "size_raw": hex(size_field),
        "flags": {
            "prev_inuse": bool(flags & PREV_INUSE),
            "is_mmapped": bool(flags & IS_MMAPPED),
            "non_main_arena": bool(flags & NON_MAIN_ARENA),
        },
        "user_addr": hex(addr + ptr_size * 2),
    }

    # Always read fd/bk speculatively (they exist if this chunk is freed,
    # regardless of this chunk's own PREV_INUSE which refers to the PREVIOUS
    # chunk's status). The caller uses _is_chunk_freed to determine actual
    # freed status.
    if len(data) >= ptr_size * 4:
        fd = int.from_bytes(data[ptr_size * 2:ptr_size * 3], byteorder="little")
        bk = int.from_bytes(data[ptr_size * 3:ptr_size * 4], byteorder="little")
        chunk["fd"] = hex(fd)
        chunk["bk"] = hex(bk)

    # Data preview (first 32 bytes of user area).
    user_data = await _read_bytes_at(sess, addr + ptr_size * 2, 32)
    if user_data:
        chunk["data_preview"] = user_data.hex()

    return chunk


async def _is_chunk_freed(sess, chunk_addr: int, chunk_size: int, ptr_size: int) -> bool:
    """Check if a chunk is freed.

    Method 1: next chunk's PREV_INUSE bit (works for unsorted/small/large bins).
    Method 2: check if chunk is in tcache (tcache free does NOT clear PREV_INUSE).
    """
    # Method 1: next chunk's PREV_INUSE.
    next_addr = chunk_addr + chunk_size
    data = await _read_bytes_at(sess, next_addr + ptr_size, ptr_size)
    if data is not None and len(data) >= ptr_size:
        next_size_field = int.from_bytes(data, byteorder="little")
        if not bool(next_size_field & PREV_INUSE):
            return True

    # Method 2: check tcache. The user data pointer is chunk_addr + 2*ptr_size.
    # If tcache->entries[idx] chain contains this user pointer, it's freed.
    user_addr = chunk_addr + ptr_size * 2
    idx = (chunk_size // (ptr_size * 2)) - 2
    if 0 <= idx < 64:
        entry_ptr = await _eval_expr(sess, f"(void*)tcache->entries[{idx}]")
        if entry_ptr and entry_ptr != 0:
            # Walk up to 10 entries to check.
            current = entry_ptr
            seen: set[int] = set()
            for _ in range(10):
                if current == 0 or current in seen:
                    break
                if current == user_addr:
                    return True
                seen.add(current)
                next_ptr = await _read_ptr_at(sess, current, ptr_size)
                if next_ptr is None or next_ptr == 0:
                    break
                # Decode safe-linking if needed.
                chunk_at = current - ptr_size * 2
                decoded = _decode_safe_link(next_ptr, chunk_at, ptr_size)
                current = decoded if decoded != next_ptr else next_ptr

    return False


# ------------------------------------------------------------------ #
# Tool registration
# ------------------------------------------------------------------ #

def register(mcp: Any, manager: Any, config: Any) -> None:

    @mcp.tool()
    @guarded("heap_chunk")
    async def heap_chunk(session_id: str, address: str) -> dict[str, Any]:
        """Parse the malloc chunk header at `address` (chunk start, not user data).
        Returns prev_size, size (with flag breakdown), fd/bk if freed, and a
        data preview. Like pwndbg's `heap` command on a single chunk.
        `address` can be hex ("0x5555...") or expression ("ptr - 0x10")."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            ptr_size = await _get_ptr_size(sess)
            version = await _detect_glibc_version(sess)

            # Resolve address.
            addr = await _eval_expr(sess, address)
            if addr is None:
                try:
                    addr = int(address, 16)
                except ValueError:
                    raise GDBError(
                        f"cannot resolve address {address!r}; "
                        "use a hex literal or valid expression"
                    )

            chunk = await _parse_chunk(sess, addr, ptr_size)
            if chunk is None:
                raise GDBError(
                    f"cannot read chunk header at {hex(addr)}; "
                    "address may be unmapped or invalid"
                )

            # Determine freed status via next chunk's PREV_INUSE.
            real_size = int(chunk["size"], 16)
            if real_size > 0:
                freed = await _is_chunk_freed(sess, addr, real_size, ptr_size)
                chunk["freed"] = freed

                # If freed and safe-linking is active, decode fd.
                if freed and _has_safe_linking(version) and "fd" in chunk:
                    fd_val = int(chunk["fd"], 16)
                    if fd_val != 0:
                        decoded = _decode_safe_link(fd_val, addr, ptr_size)
                        chunk["fd_decoded"] = hex(decoded)
                        chunk["safe_linked"] = True

            chunk["glibc_version"] = f"{version[0]}.{version[1]}"
            return ok(session_id=sess.id, chunk=chunk)

    @mcp.tool()
    @guarded("heap_layout")
    async def heap_layout(
        session_id: str,
        start: Optional[str] = None,
        count: int = 30,
    ) -> dict[str, Any]:
        """Walk the heap from base (or `start`) and parse each chunk sequentially.
        Shows the full heap layout like pwndbg's `vis_heap_chunks`.
        Returns a list of chunks with addr, size, flags, freed status and preview."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            ptr_size = await _get_ptr_size(sess)
            version = await _detect_glibc_version(sess)

            # Determine starting address.
            if start:
                base = await _eval_expr(sess, start)
                if base is None:
                    try:
                        base = int(start, 16)
                    except ValueError:
                        raise GDBError(f"cannot resolve start address {start!r}")
            else:
                base = await _find_heap_base(sess)
                if base is None:
                    raise GDBError(
                        "cannot determine heap base; pass start= explicitly "
                        "(e.g. the address from vmmap's [heap] region)"
                    )

            chunks: list[dict[str, Any]] = []
            current = base
            for _ in range(count):
                chunk = await _parse_chunk(sess, current, ptr_size)
                if chunk is None:
                    break

                real_size = int(chunk["size"], 16)
                if real_size == 0:
                    break  # Invalid/corrupted chunk.

                # Check freed status.
                freed = await _is_chunk_freed(sess, current, real_size, ptr_size)
                chunk["freed"] = freed

                # Detect top chunk: size is very large and PREV_INUSE of next
                # doesn't exist (we can't read it). Heuristic: if the next
                # chunk parse fails, this is likely the top chunk.
                next_addr = current + real_size
                next_chunk = await _parse_chunk(sess, next_addr, ptr_size)
                if next_chunk is None:
                    chunk["is_top"] = True
                    chunks.append(chunk)
                    break

                chunks.append(chunk)
                current = next_addr

            return ok(
                session_id=sess.id,
                heap_base=hex(base),
                chunk_count=len(chunks),
                chunks=chunks,
                glibc_version=f"{version[0]}.{version[1]}",
            )

    @mcp.tool()
    @guarded("heap_bins")
    async def heap_bins(
        session_id: str,
        bin_type: str = "all",
    ) -> dict[str, Any]:
        """Traverse and display heap bin linked lists.
        `bin_type`: "tcache", "fast", "unsorted", "small", "large", or "all".
        Like pwndbg's `tcache`, `fastbins`, `bins` commands.
        Shows each bin's chunk chain with safe-linking decoded."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            ptr_size = await _get_ptr_size(sess)
            version = await _detect_glibc_version(sess)
            safe_link = _has_safe_linking(version)

            result: dict[str, Any] = {
                "glibc_version": f"{version[0]}.{version[1]}",
                "safe_linking": safe_link,
            }

            wanted = bin_type.lower()
            if wanted not in ("tcache", "fast", "unsorted", "small", "large", "all"):
                raise GDBError(
                    f"unknown bin_type {bin_type!r}; "
                    "expected: tcache, fast, unsorted, small, large, all"
                )

            # --- tcache ---
            if wanted in ("tcache", "all") and _has_tcache(version):
                result["tcache"] = await _walk_tcache(sess, ptr_size, version)

            # --- fastbins ---
            if wanted in ("fast", "all"):
                result["fastbins"] = await _walk_fastbins(sess, ptr_size, version)

            # --- unsorted / small / large (main_arena bins) ---
            if wanted in ("unsorted", "small", "large", "all"):
                arena_bins = await _walk_arena_bins(sess, ptr_size, version, wanted)
                result.update(arena_bins)

            return ok(session_id=sess.id, **result)

    @mcp.tool()
    @guarded("heap_arena")
    async def heap_arena(session_id: str) -> dict[str, Any]:
        """Inspect main_arena and malloc_par (mp_) state.
        Returns top chunk, last_remainder, unsorted bin head, and tcache config.
        Like pwndbg's `arena` and `mp` commands."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            ptr_size = await _get_ptr_size(sess)
            version = await _detect_glibc_version(sess)

            arena: dict[str, Any] = {}

            # main_arena address.
            arena_addr = await _find_main_arena(sess, ptr_size)
            if arena_addr:
                arena["main_arena_addr"] = hex(arena_addr)

                # top chunk.
                top = await _eval_expr(sess, "(void*)main_arena.top")
                if top:
                    arena["top"] = hex(top)
                    # Parse the top chunk header.
                    top_chunk = await _parse_chunk(sess, top, ptr_size)
                    if top_chunk:
                        arena["top_chunk"] = top_chunk

                # last_remainder.
                lr = await _eval_expr(sess, "(void*)main_arena.last_remainder")
                if lr:
                    arena["last_remainder"] = hex(lr)

                # unsorted bin head (bins[0] = unsorted bin fd).
                # main_arena.bins[0] is the fd of the unsorted bin head.
                ub_fd = await _eval_expr(sess, "(void*)main_arena.bins[0]")
                if ub_fd:
                    arena["unsorted_bin_fd"] = hex(ub_fd)
                ub_bk = await _eval_expr(sess, "(void*)main_arena.bins[1]")
                if ub_bk:
                    arena["unsorted_bin_bk"] = hex(ub_bk)
            else:
                arena["main_arena_addr"] = None
                arena["note"] = (
                    "main_arena symbol not found; binary may be stripped. "
                    "Try: heap_bins unsorted (to infer arena from bin pointers)"
                )

            # malloc_par (mp_).
            mp: dict[str, Any] = {}
            mp_addr = await _eval_expr(sess, "(void*)&mp_")
            if mp_addr:
                mp["addr"] = hex(mp_addr)
                for field in ("trim_threshold", "top_pad", "mmap_threshold",
                              "mmap_max", "arena_max", "arena_test"):
                    val = await _eval_expr(sess, f"(unsigned long)mp_.{field}")
                    if val is not None:
                        mp[field] = hex(val)
                # tcache fields (glibc >= 2.26).
                if _has_tcache(version):
                    for field in ("tcache_bins", "tcache_max_bytes",
                                  "tcache_count"):
                        val = await _eval_expr(sess, f"(unsigned long)mp_.{field}")
                        if val is not None:
                            mp[field] = val
            arena["malloc_par"] = mp

            return ok(
                session_id=sess.id,
                arena=arena,
                glibc_version=f"{version[0]}.{version[1]}",
            )


# ------------------------------------------------------------------ #
# Bin traversal helpers
# ------------------------------------------------------------------ #

async def _walk_tcache(
    sess, ptr_size: int, version: tuple[int, int]
) -> dict[str, Any]:
    """Walk all tcache bins using GDB type system for glibc version compat.

    glibc 2.42 removed counts/key fields and shifted entries offset.
    Using tcache->entries[idx] expressions works across all versions."""
    tcache_addr = await _find_tcache(sess, ptr_size)
    if tcache_addr is None:
        return {"note": "tcache symbol not found (stripped binary or glibc < 2.26)"}

    safe_link = _has_safe_linking(version)
    tcache_bins_count = 64

    bins: list[dict[str, Any]] = []
    for idx in range(tcache_bins_count):
        # Use GDB expression to read entries[idx] — works regardless of
        # struct layout changes across glibc versions.
        entry_ptr = await _eval_expr(sess, f"(void*)tcache->entries[{idx}]")
        if entry_ptr is None or entry_ptr == 0:
            continue

        # Chunk size for this bin index.
        chunk_size = (idx + 2) * (ptr_size * 2)

        # Walk the chain to count and list chunks.
        chunks: list[dict[str, Any]] = []
        current = entry_ptr
        seen: set[int] = set()
        for _ in range(20):  # Safety limit.
            if current == 0 or current in seen:
                break
            seen.add(current)

            chunk_addr = current - ptr_size * 2
            entry: dict[str, Any] = {
                "user_addr": hex(current),
                "chunk_addr": hex(chunk_addr),
            }

            # Read the next pointer (first ptr_size bytes at current).
            next_ptr = await _read_ptr_at(sess, current, ptr_size)
            if next_ptr is not None and next_ptr != 0:
                if safe_link:
                    decoded = _decode_safe_link(next_ptr, chunk_addr, ptr_size)
                    entry["next_encoded"] = hex(next_ptr)
                    entry["next_decoded"] = hex(decoded)
                    current = decoded
                else:
                    entry["next"] = hex(next_ptr)
                    current = next_ptr
            else:
                current = 0

            chunks.append(entry)

        if chunks:  # Only report non-empty bins.
            bins.append({
                "index": idx,
                "chunk_size": hex(chunk_size),
                "count": len(chunks),
                "chunks": chunks,
            })

    return {"tcache_addr": hex(tcache_addr), "bins": bins}


async def _walk_fastbins(
    sess, ptr_size: int, version: tuple[int, int]
) -> dict[str, Any]:
    """Walk fastbin chains from main_arena.fastbinsY[]."""
    arena_addr = await _find_main_arena(sess, ptr_size)
    if arena_addr is None:
        return {"note": "main_arena symbol not found"}

    safe_link = _has_safe_linking(version)

    # fastbinsY is an array of 10 mfastbinptr entries.
    # In main_arena, fastbinsY starts after: mutex(4) + flags(4) +
    # have_fastchunks(4) + padding. The exact offset depends on glibc version.
    # Easier: use GDB expression to read each entry.
    NUM_FASTBINS = 10
    bins: list[dict[str, Any]] = []

    for idx in range(NUM_FASTBINS):
        # fastbinsY[idx] corresponds to chunk size (idx + 2) * ptr_size * 2.
        chunk_size = (idx + 2) * (ptr_size * 2)
        # Max fastbin size is typically 0x80 (10 bins * 0x10 on 64-bit).
        if chunk_size > 0x80 + ptr_size * 2:
            break

        fd_val = await _eval_expr(sess, f"(void*)main_arena.fastbinsY[{idx}]")
        if fd_val is None or fd_val == 0:
            continue

        # Walk the chain.
        chunks: list[dict[str, Any]] = []
        current = fd_val
        seen: set[int] = set()
        for _ in range(20):
            if current == 0 or current in seen:
                break
            seen.add(current)

            # current points to the fd field of a freed chunk,
            # which is at chunk_addr + ptr_size * 2 (user data area).
            chunk_addr = current - ptr_size * 2
            entry: dict[str, Any] = {
                "chunk_addr": hex(chunk_addr),
                "user_addr": hex(current),
            }

            # Read next fd.
            next_fd = await _read_ptr_at(sess, current, ptr_size)
            if next_fd is not None and next_fd != 0:
                if safe_link:
                    decoded = _decode_safe_link(next_fd, chunk_addr, ptr_size)
                    entry["fd_encoded"] = hex(next_fd)
                    entry["fd_decoded"] = hex(decoded)
                    current = decoded
                else:
                    entry["fd"] = hex(next_fd)
                    current = next_fd
            else:
                current = 0

            chunks.append(entry)

        bins.append({
            "index": idx,
            "chunk_size": hex(chunk_size),
            "chunks": chunks,
        })

    return {"bins": bins}


async def _walk_arena_bins(
    sess, ptr_size: int, version: tuple[int, int], wanted: str
) -> dict[str, Any]:
    """Walk unsorted, small, and large bins from main_arena.bins[]."""
    arena_addr = await _find_main_arena(sess, ptr_size)
    if arena_addr is None:
        return {"note": "main_arena symbol not found"}

    result: dict[str, Any] = {}

    # bins[] layout in main_arena:
    #   bins[0], bins[1] = unsorted bin (fd, bk of the bin head)
    #   bins[2..63] = small bins (62 bins, chunk sizes 0x20..0x400)
    #   bins[64..253] = large bins (63 bins)
    #
    # Each bin is a circular doubly-linked list. The bin head is at
    # &main_arena.bins[i*2] (fd) and &main_arena.bins[i*2+1] (bk).
    # A chunk's fd/bk point to the next/previous chunk's fd field.

    # --- Unsorted bin ---
    if wanted in ("unsorted", "all"):
        ub_fd = await _eval_expr(sess, "(void*)main_arena.bins[0]")
        ub_bk = await _eval_expr(sess, "(void*)main_arena.bins[1]")
        # The bin head address: &main_arena.bins[0].
        bin_head = await _eval_expr(sess, "(void*)&main_arena.bins[0]")

        unsorted: dict[str, Any] = {"fd": hex(ub_fd) if ub_fd else None,
                                     "bk": hex(ub_bk) if ub_bk else None}
        if ub_fd and bin_head and ub_fd != bin_head:
            # Walk the circular list.
            chunks = await _walk_circular_bin(sess, ub_fd, bin_head, ptr_size)
            unsorted["chunks"] = chunks
        else:
            unsorted["chunks"] = []
        result["unsorted_bin"] = unsorted

    # --- Small bins ---
    if wanted in ("small", "all"):
        small_bins: list[dict[str, Any]] = []
        for idx in range(1, 63):  # bins[2]..bins[125], i.e. small bin 1..62.
            bin_idx = idx * 2  # bins[2], bins[4], ...
            fd = await _eval_expr(sess, f"(void*)main_arena.bins[{bin_idx}]")
            bin_head = await _eval_expr(sess, f"(void*)&main_arena.bins[{bin_idx}]")
            if fd is None or fd == 0 or bin_head is None or fd == bin_head:
                continue
            chunk_size = (idx + 1) * (ptr_size * 2)
            chunks = await _walk_circular_bin(sess, fd, bin_head, ptr_size)
            small_bins.append({
                "index": idx,
                "chunk_size": hex(chunk_size),
                "chunks": chunks,
            })
        result["small_bins"] = small_bins

    # --- Large bins ---
    if wanted in ("large", "all"):
        large_bins: list[dict[str, Any]] = []
        for idx in range(63, 127):  # bins[126]..bins[253].
            bin_idx = idx * 2
            fd = await _eval_expr(sess, f"(void*)main_arena.bins[{bin_idx}]")
            bin_head = await _eval_expr(sess, f"(void*)&main_arena.bins[{bin_idx}]")
            if fd is None or fd == 0 or bin_head is None or fd == bin_head:
                continue
            chunks = await _walk_circular_bin(sess, fd, bin_head, ptr_size)
            large_bins.append({
                "index": idx - 63,
                "chunks": chunks,
            })
        result["large_bins"] = large_bins

    return result


async def _walk_circular_bin(
    sess, first_fd: int, bin_head: int, ptr_size: int, max_walk: int = 30
) -> list[dict[str, Any]]:
    """Walk a circular doubly-linked bin list.
    `first_fd` is the fd pointer of the first chunk.
    `bin_head` is the address of the bin head (to detect loop completion)."""
    chunks: list[dict[str, Any]] = []
    current = first_fd
    seen: set[int] = set()

    for _ in range(max_walk):
        if current == 0 or current == bin_head or current in seen:
            break
        seen.add(current)

        # current points to the fd field of a chunk in the bin.
        # The chunk header is at current - ptr_size * 2.
        chunk_addr = current - ptr_size * 2
        entry: dict[str, Any] = {
            "chunk_addr": hex(chunk_addr),
            "fd_addr": hex(current),
        }

        # Read fd (next) and bk (prev).
        fd = await _read_ptr_at(sess, current, ptr_size)
        bk = await _read_ptr_at(sess, current + ptr_size, ptr_size)
        if fd is not None:
            entry["fd"] = hex(fd)
        if bk is not None:
            entry["bk"] = hex(bk)

        # Read chunk size for context.
        size_data = await _read_bytes_at(sess, chunk_addr + ptr_size, ptr_size)
        if size_data:
            size_field = int.from_bytes(size_data, byteorder="little")
            entry["size"] = hex(size_field & ~SIZE_BITS)

        chunks.append(entry)

        # Move to next chunk.
        if fd is None or fd == 0 or fd == bin_head:
            break
        current = fd

    return chunks
