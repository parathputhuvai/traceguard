"""Backward- and forward-seeking contextual log extractor."""

from __future__ import annotations

from typing import List

from traceguard.config import (
    BACKWARD_READ_CHUNK_BYTES,
    DEFAULT_CONTEXT_LINES,
    DEFAULT_MAX_CONTEXT_BYTES,
    MAX_CONTEXT_BYTES,
    MAX_CONTEXT_LINES,
    MAX_LINE_LENGTH,
    MIN_CONTEXT_LINES,
)
from traceguard.models import ContextLogResult, LogLine
from traceguard.utils.errors import (
    ERR_FILE_TRUNCATED,
    ERR_INVALID_ARGUMENT,
    TraceGuardException,
)
from traceguard.utils.platform import open_regular_log_file
from traceguard.utils.sanitization import decode_and_sanitize_line, extract_timestamp


def get_log_context_engine(
    file_path: str,
    byte_offset: int,
    lines_before: int = DEFAULT_CONTEXT_LINES,
    lines_after: int = DEFAULT_CONTEXT_LINES,
    max_context_bytes: int = DEFAULT_MAX_CONTEXT_BYTES,
) -> ContextLogResult:
    """Extract sanitized lines immediately before and after `byte_offset`.

    Safely handles:
    - Backward chunk seeking bounded by `max_context_bytes`.
    - UTF-8 multi-byte boundary replacements when a byte cap cuts mid-sequence.
    - Start-of-file and end-of-file boundary flags.
    """
    if byte_offset < 0:
        raise TraceGuardException(
            code=ERR_INVALID_ARGUMENT,
            message="byte_offset must be non-negative.",
            file_path=file_path,
        )
    if not (MIN_CONTEXT_LINES <= lines_before <= MAX_CONTEXT_LINES):
        raise TraceGuardException(
            code=ERR_INVALID_ARGUMENT,
            message=f"lines_before must be between {MIN_CONTEXT_LINES} and {MAX_CONTEXT_LINES}.",
            file_path=file_path,
        )
    if not (MIN_CONTEXT_LINES <= lines_after <= MAX_CONTEXT_LINES):
        raise TraceGuardException(
            code=ERR_INVALID_ARGUMENT,
            message=f"lines_after must be between {MIN_CONTEXT_LINES} and {MAX_CONTEXT_LINES}.",
            file_path=file_path,
        )
    if max_context_bytes <= 0 or max_context_bytes > MAX_CONTEXT_BYTES:
        raise TraceGuardException(
            code=ERR_INVALID_ARGUMENT,
            message=f"max_context_bytes must be > 0 and <= {MAX_CONTEXT_BYTES}.",
            file_path=file_path,
        )

    fh, identity = open_regular_log_file(file_path)
    try:
        if identity.size == 0 and byte_offset == 0:
            empty_target = LogLine(
                line_number=1,
                byte_offset=0,
                timestamp=None,
                raw_content="",
                truncated=False,
            )
            return ContextLogResult(
                file_path=identity.canonical_path,
                target_offset=0,
                target_line=empty_target,
                before=[],
                after=[],
                reached_start_of_file=True,
                reached_end_of_file=True,
                utf8_replacement_applied=False,
            )

        if byte_offset >= identity.size:
            raise TraceGuardException(
                code=ERR_FILE_TRUNCATED,
                message=(
                    f"Target byte_offset ({byte_offset}) is at or beyond current "
                    f"file size ({identity.size})."
                ),
                file_path=identity.canonical_path,
                details={"byte_offset": byte_offset, "file_size": identity.size},
            )

        utf8_replaced_any = False

        # 1. Read target line at byte_offset
        fh.seek(byte_offset)
        raw_target = fh.readline(max_context_bytes)
        after_start_offset = byte_offset + len(raw_target)
        # If target line wasn't terminated by newline and wasn't EOF, advance to next newline
        target_byte_capped = False
        if raw_target and not raw_target.endswith(b"\n") and after_start_offset < identity.size:
            target_byte_capped = True
            # Consume remainder of target line so `after` lines align cleanly
            while True:
                extra = fh.readline(BACKWARD_READ_CHUNK_BYTES)
                if not extra:
                    break
                after_start_offset += len(extra)
                if extra.endswith(b"\n"):
                    break

        target_text, target_trunc, target_utf8_rep = decode_and_sanitize_line(
            raw_target, max_length=MAX_LINE_LENGTH
        )
        utf8_replaced_any = utf8_replaced_any or target_utf8_rep
        target_line = LogLine(
            line_number=0,
            byte_offset=byte_offset,
            timestamp=extract_timestamp(target_text),
            raw_content=target_text,
            truncated=target_trunc or target_byte_capped,
        )

        # Allocate remaining byte budget across `before` and `after`
        remaining_budget = max(0, max_context_bytes - len(raw_target))
        if lines_before > 0 and lines_after > 0:
            before_budget = remaining_budget // 2
            after_budget = remaining_budget - before_budget
        elif lines_before > 0:
            before_budget = remaining_budget
            after_budget = 0
        else:
            before_budget = 0
            after_budget = remaining_budget

        # 2. Backward-seek for `before` lines
        before_lines: List[LogLine] = []
        reached_start_of_file = byte_offset == 0

        if lines_before > 0 and byte_offset > 0 and before_budget > 0:
            window_end = byte_offset
            min_read_pos = max(0, byte_offset - before_budget)
            read_pos = window_end
            chunks: List[bytes] = []
            newlines_found = 0

            while read_pos > min_read_pos:
                step = min(BACKWARD_READ_CHUNK_BYTES, read_pos - min_read_pos)
                read_pos -= step
                fh.seek(read_pos)
                chunk = fh.read(step)
                chunks.append(chunk)
                newlines_found += chunk.count(b"\n")
                # Need lines_before + 1 newlines to be sure we have `lines_before` full lines
                if newlines_found >= lines_before + 1:
                    break

            if read_pos == 0:
                reached_start_of_file = True

            buffer = b"".join(reversed(chunks))
            # Split preserving newline endings to compute exact byte offsets
            raw_segments = buffer.splitlines(keepends=True)

            # If we did not reach BOF and the buffer started mid-line, we may have a partial
            # leading segment. Drop it if we already have enough complete lines; otherwise keep it
            # and allow UTF-8 replacement detection to flag any split multi-byte character.
            seg_offsets: List[tuple[int, bytes]] = []
            cursor_pos = read_pos
            for seg in raw_segments:
                seg_offsets.append((cursor_pos, seg))
                cursor_pos += len(seg)

            if not reached_start_of_file and len(seg_offsets) > lines_before:
                seg_offsets = seg_offsets[-lines_before:]
            elif len(seg_offsets) > lines_before:
                seg_offsets = seg_offsets[-lines_before:]

            for seg_offset, seg_bytes in seg_offsets:
                text, trunc, rep = decode_and_sanitize_line(seg_bytes, max_length=MAX_LINE_LENGTH)
                utf8_replaced_any = utf8_replaced_any or rep
                before_lines.append(
                    LogLine(
                        line_number=0,
                        byte_offset=seg_offset,
                        timestamp=extract_timestamp(text),
                        raw_content=text,
                        truncated=trunc,
                    )
                )

        # 3. Forward-read for `after` lines
        after_lines: List[LogLine] = []
        reached_end_of_file = after_start_offset >= identity.size

        if lines_after > 0 and not reached_end_of_file and after_budget > 0:
            fh.seek(after_start_offset)
            cur_pos = after_start_offset
            after_bytes_used = 0

            while len(after_lines) < lines_after and after_bytes_used < after_budget:
                allowed = after_budget - after_bytes_used
                raw_next = fh.readline(allowed)
                if not raw_next:
                    reached_end_of_file = True
                    break

                line_byte_capped = False
                next_pos = cur_pos + len(raw_next)
                if not raw_next.endswith(b"\n") and next_pos < identity.size:
                    line_byte_capped = True

                text, trunc, rep = decode_and_sanitize_line(raw_next, max_length=MAX_LINE_LENGTH)
                utf8_replaced_any = utf8_replaced_any or rep
                after_lines.append(
                    LogLine(
                        line_number=0,
                        byte_offset=cur_pos,
                        timestamp=extract_timestamp(text),
                        raw_content=text,
                        truncated=trunc or line_byte_capped,
                    )
                )
                cur_pos = next_pos
                after_bytes_used += len(raw_next)
                if cur_pos >= identity.size:
                    reached_end_of_file = True
                    break
                if line_byte_capped:
                    break

        # Assign sequential line numbers relative to the returned context window
        # (exact 1-based line numbers when reached_start_of_file is True)
        base_line_num = 1
        for idx, line in enumerate(before_lines):
            line.line_number = base_line_num + idx
        target_line.line_number = base_line_num + len(before_lines)
        for idx, line in enumerate(after_lines):
            line.line_number = target_line.line_number + 1 + idx

        return ContextLogResult(
            file_path=identity.canonical_path,
            target_offset=byte_offset,
            target_line=target_line,
            before=before_lines,
            after=after_lines,
            reached_start_of_file=reached_start_of_file,
            reached_end_of_file=reached_end_of_file,
            utf8_replacement_applied=utf8_replaced_any,
        )
    finally:
        fh.close()
