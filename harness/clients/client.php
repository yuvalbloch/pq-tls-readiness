<?php
$os = @file_get_contents("/etc/os-release");
if ($os && preg_match('/^PRETTY_NAME="?([^"\n]*)/m', $os, $m)) echo "OS {$m[1]}\n";
if (!function_exists("curl_init")) { echo "VERSION PHP " . PHP_VERSION . " | no curl extension\n"; exit(0); }
$cv = curl_version();
echo "VERSION PHP " . PHP_VERSION . " | curl " . $cv["version"] . " " . $cv["ssl_version"] . "\n";
$setting = getenv("PQ_SETTING");
$ch = curl_init(getenv("TARGET"));
curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15,
    CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0]); // only the key exchange is measured
if ($setting) {
    if (!defined("CURLOPT_SSL_EC_CURVES")) { echo "SKIP this PHP has no CURLOPT_SSL_EC_CURVES, so a group cannot be requested\n"; exit(0); }
    curl_setopt($ch, CURLOPT_SSL_EC_CURVES, $setting);
}
$body = curl_exec($ch);
if ($body === false) { echo "RESULT_ERR curl: (" . curl_errno($ch) . ") " . curl_error($ch) . "\n"; exit(0); }
echo "RESULT " . trim($body) . "\n";
