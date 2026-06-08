import java.io.*;
import java.net.*;
import java.util.*;
import javax.net.ssl.*;

/**
 * DNS Analyzer — Trabalho 1
 *
 * Compilar:  javac DnsMessage.java Main.java
 * Executar:  java Main                     (consulta todos os servidores)
 *            java Main udp <domínio>       (só UDP)
 *            java Main dot <domínio>       (só DoT)
 */
public class Main {

    // -----------------------------------------------------------------------
    // Servidores DNS UDP (porta 53)
    // -----------------------------------------------------------------------
    static final String[][] UDP_SERVERS = {
        // nome,                   ip,               categoria
        {"Google",                "8.8.8.8",         "sem filtro"},
        {"Google (sec.)",         "8.8.4.4",         "sem filtro"},
        {"Cloudflare",            "1.1.1.1",         "sem filtro"},
        {"Cloudflare (sec.)",     "1.0.0.1",         "sem filtro"},
        {"Quad9 sem filtro",      "9.9.9.10",        "sem filtro"},
        {"Verisign",              "64.6.64.6",       "sem filtro"},
        {"Quad9",                 "9.9.9.9",         "segurança"},
        {"OpenDNS",               "208.67.222.222",  "segurança"},
        {"CleanBrowsing Sec.",    "185.228.168.9",   "segurança"},
        {"AdGuard DNS",           "94.140.14.14",    "segurança"},
        {"Cloudflare Family",     "1.1.1.3",         "familiar"},
        {"OpenDNS Family",        "208.67.222.123",  "familiar"},
        {"CleanBrowsing Family",  "185.228.168.168", "familiar"},
        {"AdGuard Family",        "94.140.14.15",    "familiar"},
        {"Control D",             "76.76.2.0",       "adicional"},
        {"Comodo Secure",         "8.26.56.26",      "adicional"},
        {"Yandex DNS",            "77.88.8.8",       "adicional"},
        {"Yandex Safe",           "77.88.8.1",       "adicional"},
        {"SafeDNS",               "195.46.39.39",    "adicional"},
        {"Alternate DNS",         "198.101.242.72",  "adicional"},
        {"Baidu",                 "180.76.76.76",    "adicional"},
        {"114DNS (China)",        "114.114.114.114", "adicional"},
        {"Tencent DNSpod",        "119.29.29.29",    "adicional"},
        {"Level3",                "209.244.0.3",     "adicional"},
        {"FreeDNS",               "37.235.1.174",    "adicional"},
    };

    // -----------------------------------------------------------------------
    // Servidores DoT (porta 853)
    // -----------------------------------------------------------------------
    static final String[][] DOT_SERVERS = {
        // nome,             ip,        hostname TLS (SNI)
        {"Google DoT",      "8.8.8.8", "dns.google"},
        {"Cloudflare DoT",  "1.1.1.1", "one.one.one.one"},
        {"Quad9 DoT",       "9.9.9.9", "dns.quad9.net"},
    };

    // -----------------------------------------------------------------------
    // Domínios de teste
    // -----------------------------------------------------------------------
    static final String[][] DOMAINS = {
        {"www.example.com",     "controle"},
        {"www.pucrs.br",        "controle regional"},
        {"internetbadguys.com", "bloqueio segurança"},
        {"reddit.com",          "rede social"},
        {"tinder.com",          "familiar"},
        {"polymarket.com",      "bloqueio judicial BR"},
        {"thepiratebay.org",    "pirataria"},
        {"bet365.com",          "apostas"},
        {"pokerstars.com",      "adulto"},
    };

    static final int UDP_TIMEOUT_MS = 3000;
    static final int DOT_TIMEOUT_MS = 10000;
    static final int DNS_PORT       = 53;
    static final int DOT_PORT       = 853;

    // -----------------------------------------------------------------------
    // Main
    // -----------------------------------------------------------------------

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            // Análise completa: UDP + DoT para todos os domínios
            for (String[] d : DOMAINS) {
                queryAllUdp(d[0], d[1]);
            }
            System.out.println();
            for (String[] d : DOMAINS) {
                queryAllDot(d[0], d[1]);
            }
        } else if (args[0].equals("udp") && args.length >= 2) {
            queryAllUdp(args[1], "");
        } else if (args[0].equals("dot") && args.length >= 2) {
            queryAllDot(args[1], "");
        } else {
            System.out.println("Uso: java Main [udp|dot] [domínio]");
        }
    }

    // -----------------------------------------------------------------------
    // Consulta UDP a todos os servidores
    // -----------------------------------------------------------------------

    // Consulta o domínio via UDP (porta 53) em todos os servidores da lista UDP_SERVERS.
    // Exibe uma tabela com servidor, IP, RCODE, IPs retornados e latência em ms.
    static void queryAllUdp(String domain, String desc) throws Exception {
        System.out.printf("%n=== UDP | %s  (%s) ===%n", domain, desc);
        System.out.printf("%-24s %-16s %-10s %-30s %7s%n",
            "Servidor", "IP", "RCODE", "IPs retornados", "ms");
        System.out.println("-".repeat(90));

        for (String[] srv : UDP_SERVERS) {
            String name = srv[0], ip = srv[1];
            long start = System.nanoTime();
            DatagramSocket sock = new DatagramSocket();
            try {
                sock.setSoTimeout(UDP_TIMEOUT_MS);

                byte[] query = DnsMessage.buildQuery(domain);
                DatagramPacket send = new DatagramPacket(
                    query, query.length, InetAddress.getByName(ip), DNS_PORT);
                sock.send(send);

                byte[] buf = new byte[4096];
                DatagramPacket recv = new DatagramPacket(buf, buf.length);
                sock.receive(recv);

                double ms = (System.nanoTime() - start) / 1e6;
                byte[] raw = Arrays.copyOf(recv.getData(), recv.getLength());
                DnsMessage.Response r = DnsMessage.parseResponse(raw);

                System.out.printf("%-24s %-16s %-10s %-30s %7.1f%n",
                    name, ip, r.rcodeName,
                    r.ips.isEmpty() ? "-" : String.join(", ", r.ips), ms);

            } catch (SocketTimeoutException e) {
                double ms = (System.nanoTime() - start) / 1e6;
                System.out.printf("%-24s %-16s %-10s %-30s %7.1f%n",
                    name, ip, "TIMEOUT", "-", ms);
            } finally {
                sock.close();
            }
        }
    }

    // -----------------------------------------------------------------------
    // Consulta DoT a todos os servidores (porta 853, TLS)
    // -----------------------------------------------------------------------

    // Consulta o domínio via DoT (DNS over TLS, porta 853) em todos os servidores de DOT_SERVERS.
    // Estabelece conexão TCP, faz handshake TLS com SNI, envia a query com prefixo de 2 bytes
    // de tamanho (RFC 7858) e lê a resposta da mesma forma.
    static void queryAllDot(String domain, String desc) throws Exception {
        System.out.printf("%n=== DoT | %s  (%s) ===%n", domain, desc);
        System.out.printf("%-24s %-16s %-10s %-30s %7s%n",
            "Servidor", "IP", "RCODE", "IPs retornados", "ms");
        System.out.println("-".repeat(90));

        SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();

        for (String[] srv : DOT_SERVERS) {
            String name = srv[0], ip = srv[1], hostname = srv[2];
            long start = System.nanoTime();
            Socket raw = null;
            SSLSocket tls = null;
            try {
                byte[] query = DnsMessage.buildQuery(domain);
                // Prefixo de 2 bytes com o tamanho da mensagem (RFC 7858)
                byte[] wire = new byte[2 + query.length];
                wire[0] = (byte) ((query.length >> 8) & 0xFF);
                wire[1] = (byte) (query.length & 0xFF);
                System.arraycopy(query, 0, wire, 2, query.length);

                raw = new Socket();
                raw.connect(new InetSocketAddress(ip, DOT_PORT), DOT_TIMEOUT_MS);
                raw.setSoTimeout(DOT_TIMEOUT_MS);

                // hostname usado para SNI e validação do certificado
                tls = (SSLSocket) factory.createSocket(raw, hostname, DOT_PORT, true);
                SSLParameters p = tls.getSSLParameters();
                p.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(p);
                tls.startHandshake();

                OutputStream out = tls.getOutputStream();
                InputStream  in  = tls.getInputStream();
                out.write(wire);
                out.flush();

                // Ler 2 bytes de comprimento da resposta, depois a resposta
                byte[] lenBuf = readExact(in, 2);
                int respLen = ((lenBuf[0] & 0xFF) << 8) | (lenBuf[1] & 0xFF);
                byte[] respData = readExact(in, respLen);

                double ms = (System.nanoTime() - start) / 1e6;
                DnsMessage.Response r = DnsMessage.parseResponse(respData);

                System.out.printf("%-24s %-16s %-10s %-30s %7.1f%n",
                    name, ip, r.rcodeName,
                    r.ips.isEmpty() ? "-" : String.join(", ", r.ips), ms);

            } catch (SocketTimeoutException e) {
                double ms = (System.nanoTime() - start) / 1e6;
                System.out.printf("%-24s %-16s %-10s %-30s %7.1f%n",
                    name, ip, "TIMEOUT", "-", ms);
            } catch (Exception e) {
                double ms = (System.nanoTime() - start) / 1e6;
                System.out.printf("%-24s %-16s %-10s %-30s %7.1f%n",
                    name, ip, "ERRO", e.getMessage(), ms);
            } finally {
                try { if (tls != null) tls.close(); } catch (Exception ignored) {}
                try { if (raw != null) raw.close(); } catch (Exception ignored) {}
            }
        }
    }

    // Lê exatamente n bytes do InputStream, bloqueando até completar.
    // Necessário porque TCP não garante que todos os bytes chegam em uma única chamada read().
    static byte[] readExact(InputStream in, int n) throws IOException {
        byte[] buf = new byte[n];
        int read = 0;
        while (read < n) {
            int r = in.read(buf, read, n - read);
            if (r < 0) throw new IOException("Conexão encerrada antes de ler " + n + " bytes");
            read += r;
        }
        return buf;
    }
}
