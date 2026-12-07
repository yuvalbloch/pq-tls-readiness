using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Runtime.InteropServices;

// A plain HTTPS GET with .NET's HttpClient. Built once for net8.0 with RollForward=Major,
// so every tested .NET runtime runs the same program. Certificate checking is off: only key exchange is measured.
try
{
    var os = File.ReadAllLines("/etc/os-release").FirstOrDefault(l => l.StartsWith("PRETTY_NAME="));
    if (os != null) Console.WriteLine("OS " + os.Substring(12).Trim('"'));
}
catch { }
Console.WriteLine("VERSION " + RuntimeInformation.FrameworkDescription);
try
{
    var h = new HttpClientHandler { ServerCertificateCustomValidationCallback = (_, _, _, _) => true };
    using var c = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(15) };
    var body = c.GetStringAsync(Environment.GetEnvironmentVariable("TARGET")).GetAwaiter().GetResult();
    Console.WriteLine("RESULT " + body.Trim());
}
catch (Exception e)
{
    var inner = e;
    while (inner.InnerException != null) inner = inner.InnerException;
    Console.WriteLine("RESULT_ERR " + e.GetType().Name + ": " + e.Message + (inner != e ? " / " + inner.Message : ""));
}
