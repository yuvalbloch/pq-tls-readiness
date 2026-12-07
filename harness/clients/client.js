const https = require("https");
try {
  const m = require("fs").readFileSync("/etc/os-release", "utf8").match(/^PRETTY_NAME="?([^"\n]*)/m);
  if (m) console.log("OS", m[1]);
} catch (e) {}
console.log("VERSION", "Node", process.version, "| OpenSSL", process.versions.openssl);
const opts = { rejectUnauthorized: false, timeout: 15000 }; // only the key exchange is measured
if (process.env.PQ_SETTING) opts.ecdhCurve = process.env.PQ_SETTING;
try {
  const req = https.get(process.env.TARGET, opts, res => {
    let b = "";
    res.on("data", d => (b += d));
    res.on("end", () => console.log("RESULT", b.trim()));
  });
  req.on("error", e => console.log("RESULT_ERR", String(e)));
  req.on("timeout", () => req.destroy(new Error("timeout")));
} catch (e) {
  console.log("RESULT_ERR", String(e));
}
