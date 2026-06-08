import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Construção e parsing de mensagens DNS em formato binário — RFC 1035.
 * Não utiliza nenhuma biblioteca de abstração DNS.
 */
public class DnsMessage {

    public static final int QTYPE_A   = 1;
    public static final int QCLASS_IN = 1;

    private static final Map<Integer, String> RCODE_NAMES = new HashMap<>();
    static {
        RCODE_NAMES.put(0, "NOERROR");
        RCODE_NAMES.put(1, "FORMERR");
        RCODE_NAMES.put(2, "SERVFAIL");
        RCODE_NAMES.put(3, "NXDOMAIN");
        RCODE_NAMES.put(4, "NOTIMP");
        RCODE_NAMES.put(5, "REFUSED");
    }

    private static final Random RNG = new Random();

    // -----------------------------------------------------------------------
    // Resultado de uma consulta
    // -----------------------------------------------------------------------

    public static class Response {
        public int          rcode;
        public String       rcodeName;
        public List<String> ips = new ArrayList<>();
    }

    // -----------------------------------------------------------------------
    // Construção da mensagem de consulta (RFC 1035 §4.1)
    // -----------------------------------------------------------------------

    /**
     * Monta uma mensagem de consulta DNS tipo A em binário.
     *
     * Header (12 bytes):
     *   ID       2 bytes  — identificador aleatório
     *   FLAGS    2 bytes  — QR=0 OPCODE=0000 AA=0 TC=0 RD=1 RA=0 Z=000 RCODE=0000
     *   QDCOUNT  2 bytes  — 1 (uma pergunta)
     *   ANCOUNT  2 bytes  — 0
     *   NSCOUNT  2 bytes  — 0
     *   ARCOUNT  2 bytes  — 0
     *
     * QNAME: cada rótulo precedido pelo seu comprimento, encerrado por 0x00
     * QTYPE:  2 bytes = 1 (A)
     * QCLASS: 2 bytes = 1 (IN)
     */
    // Monta um pacote DNS binário para consulta do tipo A (IPv4) conforme RFC 1035.
    // Retorna os bytes prontos para envio via UDP ou TCP (DoT).
    public static byte[] buildQuery(String domain) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        dos.writeShort(RNG.nextInt(65534) + 1);  // ID aleatório
        dos.writeShort(0x0100);                   // Flags: RD=1
        dos.writeShort(1);                        // QDCOUNT = 1
        dos.writeShort(0);                        // ANCOUNT = 0
        dos.writeShort(0);                        // NSCOUNT = 0
        dos.writeShort(0);                        // ARCOUNT = 0

        // QNAME
        for (String label : domain.split("\\.")) {
            byte[] lb = label.getBytes(StandardCharsets.US_ASCII);
            dos.writeByte(lb.length);
            dos.write(lb);
        }
        dos.writeByte(0);        // terminador do nome

        dos.writeShort(QTYPE_A);   // QTYPE
        dos.writeShort(QCLASS_IN); // QCLASS

        dos.flush();
        return baos.toByteArray();
    }

    // -----------------------------------------------------------------------
    // Parsing da resposta (RFC 1035 §4.1)
    // -----------------------------------------------------------------------

    // Faz o parsing de uma resposta DNS binária e extrai o RCODE e os IPs retornados.
    // Lida com a seção de perguntas (pula) e a seção de respostas (extrai registros tipo A).
    public static Response parseResponse(byte[] data) {
        if (data.length < 12)
            throw new IllegalArgumentException("Resposta DNS muito curta");

        int flags   = readUint16(data, 2);
        int qdcount = readUint16(data, 4);
        int ancount = readUint16(data, 6);
        int rcode   = flags & 0x000F;

        Response resp = new Response();
        resp.rcode     = rcode;
        resp.rcodeName = RCODE_NAMES.getOrDefault(rcode, "UNKNOWN(" + rcode + ")");

        int[] off = {12};

        // Pular seção de perguntas
        for (int i = 0; i < qdcount; i++) {
            decodeName(data, off);
            off[0] += 4;  // QTYPE + QCLASS
        }

        // Parsear seção de respostas — extrair registros tipo A (IPv4)
        for (int i = 0; i < ancount; i++) {
            decodeName(data, off);               // NAME (ignorado)
            int type     = readUint16(data, off[0]);
            int rdlength = readUint16(data, off[0] + 8);
            off[0] += 10;                        // TYPE + CLASS + TTL + RDLENGTH

            if (type == QTYPE_A && rdlength == 4) {
                resp.ips.add(
                    (data[off[0]]     & 0xFF) + "." +
                    (data[off[0] + 1] & 0xFF) + "." +
                    (data[off[0] + 2] & 0xFF) + "." +
                    (data[off[0] + 3] & 0xFF)
                );
            }
            off[0] += rdlength;
        }

        return resp;
    }

    // -----------------------------------------------------------------------
    // Decodificação de nome DNS com ponteiros de compressão (RFC 1035 §4.1.4)
    // -----------------------------------------------------------------------

    // Decodifica um nome DNS a partir de um offset dentro do datagrama.
    // Suporta ponteiros de compressão (0xC0xx): evita repetir nomes já escritos no pacote.
    // off é um array de 1 elemento para permitir atualização do índice por referência.
    public static String decodeName(byte[] data, int[] off) {
        StringBuilder sb = new StringBuilder();
        boolean first = true;

        while (off[0] < data.length) {
            int len = data[off[0]] & 0xFF;

            if (len == 0) {
                off[0]++;
                break;
            }

            if ((len & 0xC0) == 0xC0) {
                // Ponteiro: próximos 14 bits = offset dentro do datagrama
                int ptr = ((len & 0x3F) << 8) | (data[off[0] + 1] & 0xFF);
                off[0] += 2;
                int[] ptrOff = {ptr};
                String suffix = decodeName(data, ptrOff);
                if (!first && !suffix.isEmpty()) sb.append('.');
                sb.append(suffix);
                return sb.toString();
            }

            off[0]++;
            if (!first) sb.append('.');
            sb.append(new String(data, off[0], len, StandardCharsets.US_ASCII));
            off[0] += len;
            first = false;
        }

        return sb.toString();
    }

    // -----------------------------------------------------------------------
    // Leitura big-endian
    // -----------------------------------------------------------------------

    // Lê 2 bytes no formato big-endian (ordem de rede) e retorna um inteiro sem sinal.
    private static int readUint16(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }
}
