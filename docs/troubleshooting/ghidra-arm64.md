# Ghidra on ARM64

Use this page if the Ghidra scan fails inside the `worker` service, for example on an ARM64 host.

## Ghidra returns a nonzero exit code

### Symptom

The `worker` log shows `ghidra_dex_done` with a `returncode` other than `0`.

```
ghidra_dex_done job_id=<id> returncode=1
```

The job result then has an `error` entry under `result.scans.ghidra`, or inside `result.scans.ghidra.results`. The entry holds the first 2000 characters of the error output of Ghidra. A tool that ran out of time reads `ghidra timed out`, and a tool that wrote too much output reads `ghidra stopped, output too large`. To read the result, see [Worker logs](../logs/worker.md).

### Cause

The error text in the result names the cause. Three causes are common.

* Ghidra cannot find a Java runtime.
* A native library that Ghidra or its Java runtime needs is missing from the image.
* The tool ran past its limit. Ghidra gets 300 seconds for each DEX file, or stopped because its output folder passed `SCAN_MAX_TOOL_DIR_MB`. See [Worker scan failures](worker-scan-failures.md).

### Fix

1. Check the Java settings in the running worker. `Dockerfile.worker` sets `JAVA_HOME` and `GHIDRA_JAVA_HOME` to `/usr/lib/jvm/default-java`.

   ```bash
   docker compose --profile intel exec worker sh -c 'echo $JAVA_HOME $GHIDRA_JAVA_HOME; $JAVA_HOME/bin/java -version'
   ```

   Both variables must print `/usr/lib/jvm/default-java`, and the `java` command must print an OpenJDK 21 version.

2. Know where `/usr/lib/jvm/default-java` comes from. `Dockerfile.worker` installs `openjdk-21-jdk-headless` and `openjdk-21-jre-headless`. It then links `default-java` to the directory of the installed `java` command, so the path does not depend on the CPU architecture. Do not set `JAVA_HOME` to an architecture specific path such as `/usr/lib/jvm/java-21-openjdk-arm64`.

3. Keep the font libraries in the image. `Dockerfile.worker` installs `libharfbuzz0b`, `libfontconfig1`, and `libfreetype6`. If you changed the Dockerfile, restore them.

4. Rebuild the worker image after any Dockerfile change.

   ```bash
   make rebuild s=worker
   ```

## Ghidra still fails

If the error persists, use these options.

* Read the error text in the job result and search for the library or message it names.
* Use the JADX result. The job result keeps the Java decompiler output under `result.scans.static.jadx`, and it does not depend on Ghidra.
* Run Ghidra on its own with the `re` profile. The `ghidra` service builds from `Dockerfile.ghidra`, which uses `eclipse-temurin:21-jdk` pinned by digest and Ghidra 11.3.1 with a checked download. It runs as the user with id 10001 and has no network. On a Linux host, `./data` must belong to that user, so run `sudo chown -R 10001:10001 ./data`. Put the files to analyze in `data/input`, then run the command below. It repeats the default `CMD` of `Dockerfile.ghidra`.

  ```bash
  make up-re
  docker compose --profile re run --rm ghidra /tmp project -import /data/input -scriptPath /app/ghidra_scripts -postScript ExtractInfo.java
  ```

  If `data/input` is empty, the service prints a usage message and exits with code `0`.

## Related pages

* [Worker scan failures](worker-scan-failures.md)
* [Worker service](../services/worker.md)
