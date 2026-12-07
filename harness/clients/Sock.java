import javax.net.ssl.*;
import java.io.*;
import java.net.URI;
import java.security.cert.X509Certificate;

// A plain HTTPS GET over the JDK's default TLS stack (JSSE). Compiled once with --release 17,
// so every tested JRE runs the same class. Certificate checking is off: only key exchange is measured.
public class Sock {
  public static void main(String[] a) {
    try (BufferedReader os = new BufferedReader(new FileReader("/etc/os-release"))) {
      for (String l; (l = os.readLine()) != null; )
        if (l.startsWith("PRETTY_NAME=")) System.out.println("OS " + l.substring(12).replace("\"", ""));
    } catch (IOException e) { }
    System.out.println("VERSION Java " + System.getProperty("java.runtime.version") + " | " + System.getProperty("java.vendor"));
    try {
      URI u = URI.create(a[0]);
      TrustManager[] all = { new X509TrustManager() {
        public void checkClientTrusted(X509Certificate[] c, String t) {}
        public void checkServerTrusted(X509Certificate[] c, String t) {}
        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; } } };
      SSLContext ctx = SSLContext.getInstance("TLS");
      ctx.init(null, all, null);
      try (SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(u.getHost(), u.getPort())) {
        s.setSoTimeout(15000);
        s.startHandshake();
        Writer w = new OutputStreamWriter(s.getOutputStream());
        w.write("GET / HTTP/1.1\r\nHost: " + u.getHost() + "\r\nConnection: close\r\n\r\n");
        w.flush();
        BufferedReader r = new BufferedReader(new InputStreamReader(s.getInputStream()));
        String l, last = null;
        while ((l = r.readLine()) != null) if (!l.isEmpty()) last = l;
        System.out.println("RESULT " + last);
      }
    } catch (Throwable e) {
      System.out.println("RESULT_ERR " + e);
    }
  }
}
