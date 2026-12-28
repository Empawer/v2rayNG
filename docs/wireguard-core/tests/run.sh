#!/usr/bin/env bash
# Tests of everything that does not need the Android SDK.
# Needs: kotlinc, JDK 17+, python3 + cryptography, and jars: bcprov, gson, junit-jupiter-api, opentest4j,
# apiguardian-api, junit-platform-console-standalone (Ubuntu: apt install libbcprov-java libgoogle-gson-java junit5).
set -e
cd "$(dirname "$0")"
ROOT=../../../V2rayNG/app/src; J=$ROOT/main/java/com/v2ray/ang; T=$ROOT/test/java/com/v2ray/ang
LIB=${LIB:-/usr/share/java}; KOTLINC=${KOTLINC:-kotlinc}; OUT=$(mktemp -d)
CP=$LIB/gson.jar:$LIB/bcprov.jar:$LIB/junit-jupiter-api.jar:$LIB/opentest4j.jar:$LIB/apiguardian-api.jar
$KOTLINC stubs/*.kt Run.kt $J/wgcore/{WgEngine,Tcp,Stack,WgOptions,WgCore}.kt \
  $J/core/{ChainProxyConfig,DnsChainWire,DnsChainSettings,DnsChainDefaults,DnsChainProxy}.kt $J/util/JsonUtil.kt \
  $T/core/{ChainProxyConfigTest,DnsChainWireTest}.kt $T/wgcore/WgOptionsTest.kt -cp $CP -include-runtime -d $OUT/t.jar
java -jar $LIB/junit-platform-console-standalone.jar -cp $OUT/t.jar:$CP --scan-classpath $OUT/t.jar
CORE_CP=$OUT/t.jar:$CP python3 -B e2e.py
