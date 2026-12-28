# ASI launcher source

`launcher.c` and `k.def` were recovered from the original v27 development archive. The launcher path was updated from `cleo\\SA_Navigator_v27\\` to the final `cleo\\SA_Navigator\\` folder used by v39. No changes were made to the executable shipped in the tested package.

The launcher uses Windows APIs to start hidden PowerShell children and attach them to a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. The pickup monitor starts automatically; the jump monitor starts when its input is available. No permanent service or scheduled task is installed.

The source targets x64 Windows and Kernel32. The original launcher was built with Clang/LLD. The source is provided for future development, but rebuilding and byte-for-byte parity with the v39 ASI have not been verified in the current environment.

SHA-256 of the shipped v39 ASI:

```text
dc8d535afd7f92e0d418375f3e9c4cdba5206637b847f1b9896b42338f9161b0
```
