# Root My Pixel Payloads

Native exploit payloads for Google Pixel devices.

## Available targets

The `src/targets/` directory contains **172 target definitions** ported from
the [IonStack](https://github.com/NebuSec/CyberMeowfia) project, covering
multiple Pixel devices and firmware versions (CP1A through CP2A).

To see the full list:

```sh
ls src/targets/
```

## How it works

1. **CVE-2026-43499** (GhostLock) — futex PI stack UAF
   - KASLR bypass via KernelSnitch or P0 Physical Oracle
   - Arbitrary kernel R/W via pipe buffer corruption + ashmem
   - CFI bypass via fake file_operations
   - Root + SELinux permissive via credential/SID patching

2. **Root daemon** — spawns via `call_usermodehelper`
   - Listens on Unix socket for commands
   - Launches `ksud late-load` to install KernelSU Next

3. **KernelSU late-load** — uses KernelSU Next
   - Loads via standard `init_module` syscall
   - Verified via ioctl on `/dev/kernelsu`

## Build

```sh
export ANDROID_NDK_HOME=/path/to/android-ndk

# Build for a specific target
make TARGET=mustang-CP2A.260705.006

# Or use convenience targets
make pixel11         # cubs: every supported build (see main README matrix)
make pixel11pro      # grizzly: every supported build (see main README matrix)
make pixel11proxl    # kodiak: every supported build (see main README matrix)
make pixel11profold  # yogi: every supported build (see main README matrix)
make pixel10a        # stallion: every supported build (see main README matrix)
make pixel10pro      # blazer: every supported build (see main README matrix)
make pixel10         # frankel: every supported build (see main README matrix)
make pixel10proxl    # mustang: every supported build (see main README matrix)
make pixel10profold  # rango: every supported build (see main README matrix)
make pixel9profold   # comet-CP2A.260705.006
make pixel9pro       # caiman-CP2A.260705.006
make pixel9proxl     # komodo-CP2A.260705.006
make pixel9          # tokay-CP2A.260705.006 / tokay-AD1A.240905.004
make pixel8pro       # husky-CP2A.260705.006
make pixel8          # shiba-CP2A.260705.006
make pixel7a         # lynx-CP2A.260705.006
make pixel7pro       # cheetah-CP2A.260705.006
make pixel7          # panther-CP2A.260705.006 / panther-BP2A.250705.008
make pixel6a         # bluejay-CP2A.260705.006 / bluejay-CP1A.260405.005
make pixel6          # oriole-CP2A.260705.006
make pixel6pro       # raven-CP2A.260705.006
make pixelfold       # felix-CP2A.260605.012
make pixeltablet     # tangorpro-BP1A.250405.007 / tangorpro-CP2A.260705.006
```

## Credits

- Exploit: [NebuSec IonStack](https://github.com/NebuSec/CyberMeowfia)
- App architecture: Adapted from [Root My Galaxy](https://github.com/BuSung-dev/Root-My-Galaxy)