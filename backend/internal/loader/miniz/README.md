# Vendored: miniz inflate (`tinfl`)

`miniz.h`, `miniz_common.h`, `miniz_tinfl.c` are copied verbatim from
[miniz](https://github.com/richgel999/miniz) (v3.1.x, single-file library by Rich
Geldreich / RAD Game Tools / Valve Software). `miniz_export.h` is a hand-written
stand-in for the file CMake normally generates (empty `MINIZ_EXPORT`).

**Why:** the Windows loader stub runs on hosts with no zlib (MinGW has no `libz`),
but the payload must be deflate-compressed so the first-drop EXE is ~3.2 MB
instead of ~8.3 MB. `tinfl` is a battle-tested, dependency-free raw-deflate
decompressor (~15 KB added to the stub).

**License:** public domain / MIT — see the headers ("Permission is hereby granted,
free of charge..." / unlicense statement). Keep them intact when updating.

**Usage here:** only the decompressor is used
(`tinfl_decompress_mem_to_mem` with `TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF`).
Compression happens on the build host with Go's `compress/flate` (raw deflate).

**Update procedure:** bump `miniz.h`, `miniz_common.h` and `miniz_tinfl.c`
together (same release); `miniz_export.h` stays as-is unless the new header
requires more export macros. `TestTinflMatchesGoDeflate` compiles the vendored
files with the host C compiler and checks they decode Go's deflate output.
