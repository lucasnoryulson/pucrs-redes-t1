import java.io.*;
import java.net.*;
import javax.net.ssl.*;

/**
 * Seção 4.2 — Comparação de Desempenho UDP vs DoT
 *
 * Compilar:  javac DnsMessage.java PerfComparison.java
 * Executar:  java PerfComparison
 *
 * Realiza N_RUNS consultas para DOMAIN em cada servidor e exibe:
 *   - tabela bruta com todos os tempos (ms)
 *   - linha de média, mínimo e máximo por servidor
 *   - marcação TIMEOUT quando o servidor não respondeu
 */
public class PerfComparison {

    static final String DOMAIN      = "www.example.com";
    static final int    N_RUNS      = 10;
    static final int    UDP_TIMEOUT = 3_000;   // ms
    static final int    DOT_TIMEOUT = 10_000;  // ms
    static final int    DNS_PORT    = 53;
    static final int    DOT_PORT    = 853;
    static final double TIMEOUT_VAL = Double.NaN; // sentinela para timeout

    // Colunas na ordem: Google UDP, Google DoT, Cloudflare UDP, Cloudflare DoT, Quad9 UDP, Quad9 DoT
    static final String[] COL_HEADERS = {
        "Google UDP", "Google DoT",
        "CF UDP",     "CF DoT",
        "Quad9 UDP",  "Quad9 DoT"
    };

    public static void main(String[] args) throws Exception {
        System.out.println("=== 4.2 Comparação de Desempenho UDP vs DoT ===");
        System.out.printf("Domínio: %s  |  %d consultas por servidor%n%n", DOMAIN, N_RUNS);

        double[][] results = new double[N_RUNS][6]; // [rodada][coluna]

        SSLSocketFactory tlsFactory = (SSLSocketFactory) SSLSocketFactory.getDefault();

        for (int run = 0; run < N_RUNS; run++) {
            System.out.printf("Rodada %2d/%d... ", run + 1, N_RUNS);
            results[run][0] = queryUdp("8.8.8.8");
            results[run][1] = queryDot("8.8.8.8", "dns.google",      tlsFactory);
            results[run][2] = queryUdp("1.1.1.1");
            results[run][3] = queryDot("1.1.1.1", "one.one.one.one", tlsFactory);
            results[run][4] = queryUdp("9.9.9.9");
            results[run][5] = queryDot("9.9.9.9", "dns.quad9.net",   tlsFactory);
            System.out.println("OK");
        }

        printTable(results);
    }

    // -----------------------------------------------------------------------

    // Envia uma consulta DNS via UDP para o servidor informado e retorna o tempo em ms.
    // Retorna Double.NaN se ocorrer timeout ou erro.
    static double queryUdp(String serverIp) {
        long start = System.nanoTime();
        try (DatagramSocket sock = new DatagramSocket()) {
            sock.setSoTimeout(UDP_TIMEOUT);
            byte[] query = DnsMessage.buildQuery(DOMAIN);
            DatagramPacket send = new DatagramPacket(
                query, query.length, InetAddress.getByName(serverIp), DNS_PORT);
            sock.send(send);
            byte[] buf = new byte[4096];
            DatagramPacket recv = new DatagramPacket(buf, buf.length);
            sock.receive(recv);
            return (System.nanoTime() - start) / 1e6;
        } catch (SocketTimeoutException e) {
            return TIMEOUT_VAL;
        } catch (Exception e) {
            return TIMEOUT_VAL;
        }
    }

    // Envia uma consulta DNS via DoT (TLS na porta 853) e retorna o tempo total em ms,
    // incluindo o handshake TLS. Retorna Double.NaN se ocorrer timeout ou erro.
    static double queryDot(String serverIp, String hostname, SSLSocketFactory factory) {
        long start = System.nanoTime();
        Socket raw = null;
        SSLSocket tls = null;
        try {
            byte[] query = DnsMessage.buildQuery(DOMAIN);
            byte[] wire = new byte[2 + query.length];
            wire[0] = (byte) ((query.length >> 8) & 0xFF);
            wire[1] = (byte) (query.length & 0xFF);
            System.arraycopy(query, 0, wire, 2, query.length);

            raw = new Socket();
            raw.connect(new InetSocketAddress(serverIp, DOT_PORT), DOT_TIMEOUT);
            raw.setSoTimeout(DOT_TIMEOUT);

            tls = (SSLSocket) factory.createSocket(raw, hostname, DOT_PORT, true);
            SSLParameters p = tls.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("HTTPS");
            tls.setSSLParameters(p);
            tls.startHandshake();

            OutputStream out = tls.getOutputStream();
            InputStream  in  = tls.getInputStream();
            out.write(wire);
            out.flush();

            byte[] lenBuf = readExact(in, 2);
            int respLen = ((lenBuf[0] & 0xFF) << 8) | (lenBuf[1] & 0xFF);
            readExact(in, respLen);

            return (System.nanoTime() - start) / 1e6;
        } catch (SocketTimeoutException e) {
            return TIMEOUT_VAL;
        } catch (Exception e) {
            return TIMEOUT_VAL;
        } finally {
            try { if (tls != null) tls.close(); } catch (Exception ignored) {}
            try { if (raw != null) raw.close(); } catch (Exception ignored) {}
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

    // -----------------------------------------------------------------------

    // Imprime a tabela completa com todos os tempos por rodada, seguida das estatísticas
    // (média, mínimo, máximo) por servidor e um resumo comparativo UDP vs DoT.
    static void printTable(double[][] results) {
        int cols = COL_HEADERS.length;

        // Cabeçalho
        System.out.println();
        System.out.printf("%-6s", "Teste");
        for (String h : COL_HEADERS) System.out.printf(" %14s", h);
        System.out.println();
        System.out.println("-".repeat(6 + 15 * cols));

        // Linhas de dados
        for (int run = 0; run < results.length; run++) {
            System.out.printf("%-6d", run + 1);
            for (int c = 0; c < cols; c++) {
                double v = results[run][c];
                if (Double.isNaN(v)) System.out.printf(" %14s", "TIMEOUT");
                else                 System.out.printf(" %13.1f", v);
            }
            System.out.println();
        }

        System.out.println("-".repeat(6 + 15 * cols));

        // Estatísticas por coluna
        double[] means = new double[cols];
        double[] mins  = new double[cols];
        double[] maxs  = new double[cols];

        for (int c = 0; c < cols; c++) {
            double sum = 0, min = Double.MAX_VALUE, max = Double.MIN_VALUE;
            int count = 0;
            for (double[] row : results) {
                double v = row[c];
                if (!Double.isNaN(v)) {
                    sum += v;
                    if (v < min) min = v;
                    if (v > max) max = v;
                    count++;
                }
            }
            means[c] = count > 0 ? sum / count : Double.NaN;
            mins[c]  = count > 0 ? min : Double.NaN;
            maxs[c]  = count > 0 ? max : Double.NaN;
        }

        printStatRow("Média",  means, cols);
        printStatRow("Mínimo", mins,  cols);
        printStatRow("Máximo", maxs,  cols);

        System.out.println();
        System.out.println("=== Resumo (média em ms) ===");
        System.out.printf("%-20s  UDP     DoT%n", "Servidor");
        System.out.println("-".repeat(40));
        String[][] pairs = {{"Google",     "0", "1"},
                            {"Cloudflare", "2", "3"},
                            {"Quad9",      "4", "5"}};
        for (String[] pair : pairs) {
            int u = Integer.parseInt(pair[1]);
            int d = Integer.parseInt(pair[2]);
            System.out.printf("%-20s %6s  %6s%n",
                pair[0],
                Double.isNaN(means[u]) ? "TIMEOUT" : String.format("%.1f", means[u]),
                Double.isNaN(means[d]) ? "TIMEOUT" : String.format("%.1f", means[d]));
        }
    }

    // Imprime uma linha de estatística (Média, Mínimo ou Máximo) formatada para a tabela.
    static void printStatRow(String label, double[] vals, int cols) {
        System.out.printf("%-6s", label);
        for (double v : vals) {
            if (Double.isNaN(v)) System.out.printf(" %14s", "N/A");
            else                 System.out.printf(" %13.1f", v);
        }
        System.out.println();
    }
}
