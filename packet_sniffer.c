#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <pcap.h>

#define ETH_HDR_LEN 14
#define MAX_FILE_NAME 128
#define MAX_FLOWS 256

typedef struct {
    char name[MAX_FILE_NAME];
    pcap_dumper_t *dumper;
} FlowFile;

static FlowFile flow_files[MAX_FLOWS];
static int flow_count = 0;
static pcap_t *capture_handle = NULL;

static void list_interfaces(void);
static void start_capture(const char *interface_name);
static void handle_packet(u_char *user, const struct pcap_pkthdr *header, const u_char *packet);
static pcap_dumper_t *get_flow_dumper(const char *file_name);
static void cleanup(void);
static void handle_signal(int signal_number);

int main(int argc, char *argv[]) {
    const char *interface_name = (argc > 1) ? argv[1] : "eth0";

    if (argc > 1 && (!strcmp(argv[1], "-l") || !strcmp(argv[1], "--list"))) {
        list_interfaces();
        return 0;
    }

    if (argc > 1 && (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help"))) {
        printf("Usage: sudo %s [interface]\n", argv[0]);
        printf("       %s --list\n", argv[0]);
        return 0;
    }

    if (geteuid() != 0) {
        fprintf(stderr, "Run with sudo: sudo %s %s\n", argv[0], interface_name);
        return 1;
    }

    signal(SIGINT, handle_signal);
    start_capture(interface_name);
    cleanup();
    return 0;
}

static void list_interfaces(void) {
    char error_buffer[PCAP_ERRBUF_SIZE];
    pcap_if_t *devices = NULL;

    if (pcap_findalldevs(&devices, error_buffer) == -1) {
        fprintf(stderr, "Could not list interfaces: %s\n", error_buffer);
        return;
    }

    printf("Available interfaces:\n");
    for (pcap_if_t *device = devices; device != NULL; device = device->next) {
        printf("- %s", device->name);
        if (device->description) {
            printf(" (%s)", device->description);
        }
        printf("\n");
    }

    pcap_freealldevs(devices);
}

static void start_capture(const char *interface_name) {
    char error_buffer[PCAP_ERRBUF_SIZE];
    struct bpf_program filter_program;

    capture_handle = pcap_open_live(interface_name, BUFSIZ, 1, 1000, error_buffer);
    if (capture_handle == NULL) {
        fprintf(stderr, "Could not open interface %s: %s\n", interface_name, error_buffer);
        exit(EXIT_FAILURE);
    }

    if (pcap_compile(capture_handle, &filter_program, "tcp", 0, PCAP_NETMASK_UNKNOWN) == -1 ||
        pcap_setfilter(capture_handle, &filter_program) == -1) {
        fprintf(stderr, "Could not apply TCP filter: %s\n", pcap_geterr(capture_handle));
        pcap_close(capture_handle);
        capture_handle = NULL;
        exit(EXIT_FAILURE);
    }

    printf("Capturing TCP traffic on %s\n", interface_name);
    printf("Press Ctrl+C to stop.\n\n");

    pcap_loop(capture_handle, 0, handle_packet, NULL);
    pcap_freecode(&filter_program);
}

static pcap_dumper_t *get_flow_dumper(const char *file_name) {
    for (int i = 0; i < flow_count; i++) {
        if (strcmp(flow_files[i].name, file_name) == 0) {
            return flow_files[i].dumper;
        }
    }

    if (flow_count >= MAX_FLOWS) {
        fprintf(stderr, "Flow limit reached. Skipping %s\n", file_name);
        return NULL;
    }

    pcap_dumper_t *dumper = pcap_dump_open(capture_handle, file_name);
    if (dumper == NULL) {
        fprintf(stderr, "Could not create %s: %s\n", file_name, pcap_geterr(capture_handle));
        return NULL;
    }

    strncpy(flow_files[flow_count].name, file_name, MAX_FILE_NAME - 1);
    flow_files[flow_count].name[MAX_FILE_NAME - 1] = '\0';
    flow_files[flow_count].dumper = dumper;
    flow_count++;

    return dumper;
}

static void handle_packet(u_char *user, const struct pcap_pkthdr *header, const u_char *packet) {
    (void)user;

    if (header->caplen < ETH_HDR_LEN + sizeof(struct ip)) {
        return;
    }

    /* Skip the Ethernet header and read the IPv4/TCP headers*/
    const struct ip *ip_header = (const struct ip *)(packet + ETH_HDR_LEN);
    if (ip_header->ip_v != 4 || ip_header->ip_p != IPPROTO_TCP) {
        return;
    }

    unsigned int ip_header_length = ip_header->ip_hl * 4;
    if (header->caplen < ETH_HDR_LEN + ip_header_length + sizeof(struct tcphdr)) {
        return;
    }

    const struct tcphdr *tcp_header = (const struct tcphdr *)((const u_char *)ip_header + ip_header_length);

    char source_ip[INET_ADDRSTRLEN];
    char destination_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip_header->ip_src, source_ip, sizeof(source_ip));
    inet_ntop(AF_INET, &ip_header->ip_dst, destination_ip, sizeof(destination_ip));

    char file_name[MAX_FILE_NAME];
    snprintf(file_name, sizeof(file_name), "%s_%u-to-%s_%u.pcap",
             source_ip, ntohs(tcp_header->th_sport),
             destination_ip, ntohs(tcp_header->th_dport));

    /* Replace dots so the flow name works as a file name */
    for (char *character = file_name; *character; character++) {
        if (*character == '.' || *character == ':') {
            *character = '_';
        }
    }

    pcap_dumper_t *dumper = get_flow_dumper(file_name);
    if (dumper == NULL) {
        return;
    }

    pcap_dump((u_char *)dumper, header, packet);

    printf("[TCP] %s:%u -> %s:%u | %u bytes | Flags:",
           source_ip, ntohs(tcp_header->th_sport),
           destination_ip, ntohs(tcp_header->th_dport),
           header->len);

    if (tcp_header->th_flags & TH_SYN) printf(" SYN");
    if (tcp_header->th_flags & TH_ACK) printf(" ACK");
    if (tcp_header->th_flags & TH_FIN) printf(" FIN");
    if (tcp_header->th_flags & TH_RST) printf(" RST");
    printf("\n");
}

static void cleanup(void) {
    for (int i = 0; i < flow_count; i++) {
        pcap_dump_close(flow_files[i].dumper);
    }

    if (capture_handle != NULL) {
        pcap_close(capture_handle);
        capture_handle = NULL;
    }

    printf("\nCapture finished. Saved %d flow files.\n", flow_count);
}

static void handle_signal(int signal_number) {
    (void)signal_number;
    if (capture_handle != NULL) {
        pcap_breakloop(capture_handle);
    }
}
