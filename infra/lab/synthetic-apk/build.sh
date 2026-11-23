#!/bin/sh
# Runs inside a disposable, network-less container from the pinned MobSF image.
set -e
cd /work   # mount infra/lab/synthetic-apk (or a copy) at /work; output goes to /work/out
T=/home/mobsf/Mobile-Security-Framework-MobSF/mobsf/StaticAnalyzer/tools
rm -rf out/* && mkdir -p out
java -jar $T/apktool_3.0.3.jar b src -o out/unsigned.apk
zipalign -p -f 4 out/unsigned.apk out/aligned.apk
# Throwaway lab key, 2 days, generated and discarded inside this container.
keytool -genkeypair -keystore /tmp/lab.jks -storepass labonly-throwaway -keypass labonly-throwaway -alias lab \
  -dname "CN=VAPT360 Lab Throwaway Key" -keyalg RSA -keysize 2048 -validity 2 >/dev/null 2>&1
apksigner sign --ks /tmp/lab.jks --ks-pass pass:labonly-throwaway --out out/vapt360-lab.apk out/aligned.apk
apksigner verify out/vapt360-lab.apk && echo "signature verified"
rm -f out/unsigned.apk out/aligned.apk out/*.idsig /tmp/lab.jks
ls -l out
