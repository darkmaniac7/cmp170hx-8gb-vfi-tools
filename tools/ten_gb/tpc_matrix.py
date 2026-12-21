"""Interactive 8x8 GPC x TPC manual exclusion editor (curses + text fallback).

Inspired by lixiangwuxian/cmpunlocker-efi's matrix UX, upgraded with silicon
safety: hardware-defective GPCs/TPCs are locked ('D') and can NEVER be enabled.
Operators can only toggle manual exclusions ('M') on healthy silicon ('0')  - 
e.g. masking a flaky TPC/GPC flagged by the SM arithmetic census.
"""
from __future__ import annotations

import contextlib
import errno
import os
import re
import select
import signal
import sys
import termios
import time


def build_matrix_state(
    gpc_defective: int,
    tpc_defectives: list[int],
    manual_exclude_gpcs: list[int] | tuple[int, ...] = (),
    manual_exclude_tpcs: list[tuple[int, int]] | list[list[int]] = (),
) -> tuple[list[list[bool]], list[list[bool]]]:
    """Return (defective[8][8], manual[8][8]) boolean grids."""
    def_grid = [
        [bool((gpc_defective >> g) & 1) or bool((tpc_defectives[g] >> t) & 1) for t in range(8)]
        for g in range(8)
    ]
    man_gpc = set(int(g) for g in manual_exclude_gpcs)
    man_tpc = {(int(g), int(t)) for g, t in manual_exclude_tpcs}
    man_grid = [
        [(g in man_gpc) or ((g, t) in man_tpc) for t in range(8)]
        for g in range(8)
    ]
    return def_grid, man_grid


def extract_manual_exclusions(
    def_grid: list[list[bool]],
    man_grid: list[list[bool]],
) -> tuple[list[int], list[list[int]]]:
    """Convert edited manual grid into (exclude_gpcs, exclude_tpcs) lists.

    If every non-defective TPC in a non-defective GPC is manually masked, promote
    that whole GPC to exclude_gpcs (preventing illegal active-GPC-with-0-TPCs!).
    """
    exclude_gpcs: list[int] = []
    exclude_tpcs: list[list[int]] = []
    for g in range(8):
        if all(def_grid[g]):
            continue
        non_def_cols = [t for t in range(8) if not def_grid[g][t]]
        if non_def_cols and all(man_grid[g][t] for t in non_def_cols):
            exclude_gpcs.append(g)
        else:
            for t in non_def_cols:
                if man_grid[g][t]:
                    exclude_tpcs.append([g, t])
    return exclude_gpcs, exclude_tpcs


def count_open_tpcs(def_grid: list[list[bool]], man_grid: list[list[bool]]) -> int:
    total = 0
    for g in range(8):
        if all(def_grid[g]) or all(def_grid[g][t] or man_grid[g][t] for t in range(8)):
            continue
        total += sum(1 for t in range(8) if not def_grid[g][t] and not man_grid[g][t])
    return total


def render_matrix_lines(
    ecid: str,
    def_grid: list[list[bool]],
    man_grid: list[list[bool]],
) -> list[str]:
    lines = [
        f"TPC Exclusion Matrix - ECID {ecid}  (0=active, M=manual mask, D=HW defective/locked)",
        "        " + " ".join(f"T{t}" for t in range(8)),
    ]
    for g in range(8):
        cells = []
        for t in range(8):
            if def_grid[g][t]:
                cells.append(" D")
            elif man_grid[g][t]:
                cells.append(" M")
            else:
                cells.append(" 0")
        note = ""
        if all(def_grid[g]):
            note = "  [HW DEFECTIVE GPC]"
        elif all(def_grid[g][t] or man_grid[g][t] for t in range(8)):
            note = "  [MANUALLY EXCLUDED GPC]"
        lines.append(f"GPC{g}    " + " ".join(cells) + note)
    tpcs = count_open_tpcs(def_grid, man_grid)
    lines.append(f"Planned active: {tpcs}/64 TPCs = {tpcs * 2}/128 SMs")
    return lines


def _edit_text(
    ecid: str,
    def_grid: list[list[bool]],
    man_grid: list[list[bool]],
) -> list[list[bool]] | None:
    print("Commands: '<g> <t>' toggle TPC | 'g <g>' toggle whole GPC | 'r' reset manual | Enter save | 'q' cancel")
    while True:
        try:
            print("\n".join(render_matrix_lines(ecid, def_grid, man_grid)))
            raw = input("matrix> ").strip().lower()
        except (EOFError, KeyboardInterrupt, OSError):
            return None
        if not raw:
            if count_open_tpcs(def_grid, man_grid) > 0:
                return man_grid
            print("ERROR: At least one TPC must remain active.")
        elif raw == "q":
            return None
        elif raw == "r":
            man_grid = [[False] * 8 for _ in range(8)]
        elif re.fullmatch(r"g\s+[0-7]", raw):
            g = int(raw.split()[1])
            if all(def_grid[g]):
                print(f"GPC{g} is hardware-defective (locked).")
            else:
                turn_off = not all(def_grid[g][t] or man_grid[g][t] for t in range(8))
                for t in range(8):
                    if not def_grid[g][t]:
                        man_grid[g][t] = turn_off
        elif re.fullmatch(r"[0-7][\s,:]+[0-7]", raw):
            g, t = int(raw[0]), int(raw[-1])
            if def_grid[g][t]:
                print(f"GPC{g}:TPC{t} is hardware-defective (locked).")
            else:
                man_grid[g][t] = not man_grid[g][t]
        else:
            print("Invalid input. Use e.g. '3 0', 'g 3', 'r', Enter, or 'q'.")


def _tty_gone(was_tty: bool, terminated: list[bool]) -> bool:
    if terminated[0]:
        return True
    if not was_tty:
        return False
    try:
        fd = sys.stdin.fileno()
    except (OSError, ValueError, AttributeError):
        return True
    if fd < 0:
        return True
    try:
        p = select.poll()
        p.register(fd, select.POLLHUP | select.POLLERR | select.POLLNVAL)
        ev = p.poll(0)
        if ev and (ev[0][1] & (select.POLLHUP | select.POLLERR | select.POLLNVAL)):
            return True
    except (OSError, ValueError):
        return True
    try:
        if not os.isatty(fd):
            return True
        termios.tcgetattr(fd)
    except (OSError, termios.error, ValueError):
        return True
    return False


def _edit_curses(
    ecid: str,
    def_grid: list[list[bool]],
    man_grid: list[list[bool]],
    screen=None,
) -> list[list[bool]] | None:
    import curses

    terminated = [False]
    try:
        was_tty = bool(screen is None and sys.stdin.isatty())
    except (OSError, ValueError):
        was_tty = False

    def body(scr):
        nonlocal man_grid
        real_scr = getattr(type(scr), "__module__", "") == "_curses"
        with contextlib.suppress(curses.error, OSError):
            curses.curs_set(0)
        scr.keypad(True)
        if (real_scr or was_tty) and hasattr(scr, "timeout"):
            scr.timeout(250)
        row = col = 0
        msg = ""
        fast_err = 0
        moves = {
            curses.KEY_UP: (-1, 0),
            "k": (-1, 0),
            curses.KEY_DOWN: (1, 0),
            "j": (1, 0),
            curses.KEY_LEFT: (0, -1),
            "h": (0, -1),
            curses.KEY_RIGHT: (0, 1),
            "l": (0, 1),
        }
        while True:
            if _tty_gone(was_tty, terminated):
                return None
            t0 = time.monotonic()
            try:
                scr.erase()
                lines = render_matrix_lines(ecid, def_grid, man_grid)
                with contextlib.suppress(curses.error):
                    scr.addstr(0, 0, lines[0])
                    scr.addstr(2, 0, lines[1])
                    for g in range(8):
                        scr.addstr(3 + g, 0, f"GPC{g}    ")
                        for t in range(8):
                            ch = " D" if def_grid[g][t] else (" M" if man_grid[g][t] else " 0")
                            attr = curses.A_BOLD if man_grid[g][t] else (curses.A_DIM if def_grid[g][t] else curses.A_NORMAL)
                            if (g, t) == (row, col):
                                attr |= curses.A_REVERSE
                            scr.addstr(3 + g, 8 + 3 * t, ch, attr)
                        if all(def_grid[g]):
                            scr.addstr(3 + g, 34, "[HW DEFECTIVE]")
                        elif all(def_grid[g][t] or man_grid[g][t] for t in range(8)):
                            scr.addstr(3 + g, 34, "[EXCLUDED GPC]")
                    scr.addstr(12, 0, lines[-1])
                    scr.addstr(14, 0, "arrows/hjkl move | Space toggle TPC | g toggle GPC | r reset | Enter save | q cancel")
                    if msg:
                        scr.addstr(15, 0, msg)
                scr.refresh()
                t0 = time.monotonic()
                key = scr.get_wch()
                dt = time.monotonic() - t0
            except curses.error:
                dt = time.monotonic() - t0
                if _tty_gone(was_tty, terminated):
                    return None
                if real_scr or was_tty:
                    if dt < 0.05:
                        fast_err += 1
                        if fast_err >= 8:
                            return None
                    else:
                        fast_err = 0
                    continue
                return None
            except KeyboardInterrupt:
                return None
            except OSError as exc:
                if _tty_gone(was_tty, terminated) or getattr(exc, "errno", None) in (errno.EIO, errno.ENXIO):
                    return None
                raise
            if _tty_gone(was_tty, terminated):
                return None
            if key == -1:
                if _tty_gone(was_tty, terminated):
                    return None
                if real_scr or was_tty:
                    if dt < 0.05:
                        fast_err += 1
                        if fast_err >= 8:
                            return None
                    else:
                        fast_err = 0
                    continue
                return None
            fast_err = 0
            msg = ""
            if key == curses.KEY_RESIZE:
                continue
            if key in moves:
                row = (row + moves[key][0]) % 8
                col = (col + moves[key][1]) % 8
            elif key == " ":
                if def_grid[row][col]:
                    msg = f"GPC{row}:TPC{col} is HW-defective (locked)."
                else:
                    man_grid[row][col] = not man_grid[row][col]
            elif key in ("g", "G"):
                if all(def_grid[row]):
                    msg = f"GPC{row} is HW-defective (locked)."
                else:
                    turn_off = not all(def_grid[row][t] or man_grid[row][t] for t in range(8))
                    for t in range(8):
                        if not def_grid[row][t]:
                            man_grid[row][t] = turn_off
            elif key in ("r", "R"):
                man_grid = [[False] * 8 for _ in range(8)]
            elif key in ("\n", "\r", curses.KEY_ENTER):
                if count_open_tpcs(def_grid, man_grid) > 0:
                    return man_grid
                msg = "At least one TPC must stay active."
            elif key in ("q", "Q", "\x1b"):
                return None

    if screen is not None:
        return body(screen)
    prev_hup = None
    prev_term = None

    def _on_term(_signum, _frame):
        terminated[0] = True

    try:
        prev_hup = signal.signal(signal.SIGHUP, _on_term)
        prev_term = signal.signal(signal.SIGTERM, _on_term)
    except (ValueError, OSError):
        pass
    stdscr = None
    try:
        stdscr = curses.initscr()
        with contextlib.suppress(curses.error, OSError):
            curses.noecho()
            curses.cbreak()
            stdscr.keypad(True)
        with contextlib.suppress(curses.error, OSError):
            curses.start_color()
        return body(stdscr)
    except curses.error:
        if _tty_gone(was_tty, terminated):
            return None
        raise
    except OSError as exc:
        if _tty_gone(was_tty, terminated) or getattr(exc, "errno", None) in (errno.EIO, errno.ENXIO):
            return None
        raise
    finally:
        if stdscr is not None:
            for fn in (
                lambda: stdscr.keypad(False),
                curses.echo,
                curses.nocbreak,
                curses.endwin,
            ):
                with contextlib.suppress(curses.error, OSError):
                    fn()
        if prev_hup is not None:
            with contextlib.suppress(ValueError, OSError):
                signal.signal(signal.SIGHUP, prev_hup)
        if prev_term is not None:
            with contextlib.suppress(ValueError, OSError):
                signal.signal(signal.SIGTERM, prev_term)


def edit_tpc_matrix(
    ecid: str,
    gpc_defective: int,
    tpc_defectives: list[int],
    manual_exclude_gpcs: list[int] | tuple[int, ...] = (),
    manual_exclude_tpcs: list[tuple[int, int]] | list[list[int]] = (),
    *,
    screen=None,
    force_text: bool = False,
) -> tuple[list[int], list[list[int]]] | None:
    """Launch interactive matrix editor and return updated (exclude_gpcs, exclude_tpcs) or None."""
    def_grid, man_grid = build_matrix_state(
        gpc_defective, tpc_defectives, manual_exclude_gpcs, manual_exclude_tpcs
    )
    if force_text:
        res = _edit_text(ecid, def_grid, man_grid)
    elif screen is not None:
        res = _edit_curses(ecid, def_grid, man_grid, screen=screen)
    elif sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get("TERM", "dumb") != "dumb":
        try:
            res = _edit_curses(ecid, def_grid, man_grid)
        except Exception:
            if sys.stdin.isatty() and sys.stdout.isatty():
                res = _edit_text(ecid, def_grid, man_grid)
            else:
                res = None
    else:
        res = _edit_text(ecid, def_grid, man_grid)
    if res is None:
        return None
    return extract_manual_exclusions(def_grid, res)
