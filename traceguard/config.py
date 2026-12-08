"""Global limits, constants, and default thresholds for TraceGuard v5.0."""

# Execution deadlines (seconds)
DEFAULT_DEADLINE_SECONDS: float = 10.0
MAX_DEADLINE_SECONDS: float = 10.0
MAX_REGEX_TIMEOUT_SECONDS: float = 2.0

# Byte scan & context caps
DEFAULT_MAX_BYTES_PER_CALL: int = 26_214_400  # 25 MiB
MAX_BYTES_PER_CALL: int = 26_214_400          # 25 MiB hard ceiling
DEFAULT_MAX_CONTEXT_BYTES: int = 104_857      # ~100 KiB
MAX_CONTEXT_BYTES: int = 262_144              # 256 KiB hard ceiling
BACKWARD_READ_CHUNK_BYTES: int = 8_192        # 8 KiB backward seek chunk

# Match & line limits
DEFAULT_MAX_MATCHES: int = 50
MIN_MAX_MATCHES: int = 1
MAX_MAX_MATCHES: int = 200
MAX_LINE_LENGTH: int = 4_096                  # Bounded line truncation length

# Context line limits
DEFAULT_CONTEXT_LINES: int = 10
MIN_CONTEXT_LINES: int = 0
MAX_CONTEXT_LINES: int = 50

# Aggregation limits
DEFAULT_TOP_N: int = 20
MIN_TOP_N: int = 1
MAX_TOP_N: int = 100
DEFAULT_MAX_UNIQUE_GROUPS: int = 10_000
MAX_UNIQUE_GROUPS_CEILING: int = 50_000

# Cursor configuration
PATTERN_HASH_LENGTH: int = 8
