#!/bin/sh
# full regression on a linux box: fixtures, crypto vectors, host tests (real attacks in forked children), jvm integration.
# needs: g++, python3 + cryptography, jdk. run from the project root.
set -e
cd "$(dirname "$0")/.."
JH=${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}/include
python3 tests/mkfix.py
mkdir -p /tmp/acinject /tmp/jvmlibs /tmp/jvmcls
G="gcc -shared -fPIC -O1"
for n in libinjected libcheatx libwhitelisted_x; do $G -o /tmp/acinject/$n.so tests/fix/stub.c; done
$G -o /tmp/acinject/libpre.so tests/fix/pre.c
$G -o tests/fix/libgotfake.so tests/fix/gotfake.c
$G -o tests/fix/libfrida-agent.so tests/fix/stub.c
$G -o tests/fix/libwarnme.so tests/fix/stub.c
$G -Wl,-soname,libGame.so -o tests/fix/libGame.so tests/fix/game_stub.c
AC="jni/ac/ac_crypto.cpp jni/ac/ac_apk.cpp jni/ac/ac_checks.cpp jni/ac/ac_core.cpp"
g++ -std=c++14 -O2 -o /tmp/t_crypto tests/test_crypto.cpp jni/ac/ac_crypto.cpp && /tmp/t_crypto
g++ -std=c++14 -O1 -g -DAC_HOST_TEST -fvisibility=hidden -Wl,-z,now -no-pie -o /tmp/t_ac tests/test_ac.cpp $AC -ldl -lz -lpthread && /tmp/t_ac
g++ -std=c++14 -O2 -fPIC -shared -fvisibility=hidden -fvisibility-inlines-hidden -DAC_HOST_TEST -I$JH -I$JH/linux -Wl,-soname,libAntiCheat.so -Wl,--version-script=jni/ac/exports.map -o /tmp/jvmlibs/libAntiCheat.so $AC jni/ac/ac_jni.cpp -ldl -lz -lpthread
g++ -std=c++14 -O2 -fPIC -shared -fvisibility=hidden -DAC_HOST_TEST -I$JH -I$JH/linux -Wl,-soname,libGame.so -o /tmp/jvmlibs/libGame.so jni/game/game.cpp -ldl -lpthread
javac --release 8 -nowarn -d /tmp/jvmcls src/com/vsi7a/acdemo/AcBridge.java src/com/vsi7a/acdemo/Game.java tests/jvm/com/vsi7a/acdemo/Harness.java 2>/dev/null
export AC_TEST_CERT="" AC_TEST_ALLOW="/usr/:/lib:$PWD/:/tmp/" AC_TEST_ANON_OK=1
echo "jvm integration"
for m in no-ac normal attack-decoy attack-secint attack-secint-silent forged-list no-data block-app no-apps not-booted; do
  java -Xint -Djava.library.path=/tmp/jvmlibs -cp /tmp/jvmcls com.vsi7a.acdemo.Harness $m 2>&1 | grep -v "JAVA_TOOL_OPTIONS\|_JAVA_OPTIONS"
done
