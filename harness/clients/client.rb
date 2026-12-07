require "openssl"
require "socket"
require "uri"

os = File.read("/etc/os-release")[/^PRETTY_NAME="?([^"\n]*)/, 1] rescue nil
puts "OS #{os}" if os
puts "VERSION Ruby #{RUBY_VERSION} | #{OpenSSL::OPENSSL_LIBRARY_VERSION}"
$stdout.flush
begin
  u = URI(ENV.fetch("TARGET"))
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE # only the key exchange is measured
  s = ENV["PQ_SETTING"].to_s
  unless s.empty?
    ctx.respond_to?(:groups=) ? (ctx.groups = s) : (ctx.ecdh_curves = s)
  end
  tcp = Socket.tcp(u.host, u.port, connect_timeout: 15)
  ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
  ssl.hostname = u.host
  ssl.sync_close = true
  ssl.connect
  ssl.write("GET / HTTP/1.1\r\nHost: #{u.host}\r\nConnection: close\r\n\r\n")
  body = ssl.read.to_s.split(/\r?\n/).reject(&:empty?).last
  ssl.close
  puts "RESULT #{body}"
rescue Exception => e
  puts "RESULT_ERR #{e.class}: #{e.message}"
end
