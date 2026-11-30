param([switch]$Live)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$workspaceRoot = Split-Path $projectRoot -Parent
$cache = Join-Path $workspaceRoot '.gradle-user-home\caches\modules-2\files-2.1'
if (!(Test-Path -LiteralPath $cache)) {
    $cache = Join-Path $workspaceRoot '.gradle\caches\modules-2\files-2.1'
}
function Find-Jar([string]$group, [string]$artifact, [string]$version) {
    $base = Join-Path $cache "$group\$artifact\$version"
    $found = Get-ChildItem -LiteralPath $base -Recurse -Filter '*.jar' | Select-Object -First 1
    if (!$found) { throw "Missing dependency: $group $artifact $version" }
    $found.FullName
}
$stdlib = Find-Jar 'org.jetbrains.kotlin' 'kotlin-stdlib' '1.9.24'
$compiler = @(
    (Find-Jar 'org.jetbrains.kotlin' 'kotlin-compiler-embeddable' '1.9.24'), $stdlib,
    (Find-Jar 'org.jetbrains.kotlin' 'kotlin-script-runtime' '1.9.24'),
    (Find-Jar 'org.jetbrains.kotlin' 'kotlin-reflect' '1.6.10'),
    (Find-Jar 'org.jetbrains.intellij.deps' 'trove4j' '1.0.20200330'),
    (Find-Jar 'org.jetbrains' 'annotations' '13.0')
) -join ';'
$runtime = @($stdlib, (Find-Jar 'com.google.code.gson' 'gson' '2.10.1'),
    (Find-Jar 'org.jetbrains.kotlinx' 'kotlinx-coroutines-core-jvm' '1.8.1'),
    (Find-Jar 'org.jetbrains' 'annotations' '13.0')) -join ';'
$output = Join-Path $projectRoot 'build\security-regression'
New-Item -ItemType Directory -Path $output -Force | Out-Null
$core = Join-Path $projectRoot 'app\src\main\java\ru\diploma\qrshield\core'
$sources = @('DomainSuffixes.kt','UrlParser.kt','Detection.kt','RiskRules.kt','YandexProtocol.kt','YandexApi.kt','LinkOpeningPolicy.kt') |
    ForEach-Object { Join-Path $core $_ }
$sources += Join-Path $projectRoot 'tests\SecurityRegression.kt'
$java = 'E:\DIPLOMAINNA\jdk17\bin\java.exe'
& $java -cp $compiler org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect -jvm-target 17 -classpath $runtime -d $output @sources
if ($LASTEXITCODE -ne 0) { throw 'Security regression compilation failed' }
$runArgs = @($projectRoot)
if ($Live) { $runArgs += '--live' }
& $java -cp "$output;$runtime" SecurityRegressionKt @runArgs
if ($LASTEXITCODE -ne 0) { throw 'Security regression failed' }
