#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fanotify.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <unistd.h>

#define EVENT_BUFFER_SIZE (64U * 1024U)
#define DATABASE_LINE_SIZE 4096U

typedef struct {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t block[64];
    size_t used;
} sha256_context;

typedef struct {
    char hash[65];
} signature_entry;

static volatile sig_atomic_t stop_requested = 0;
static signature_entry* signatures = NULL;
static size_t signature_count = 0;

static const uint32_t round_constants[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static uint32_t rotate_right(uint32_t value, unsigned amount)
{
    return (value >> amount) | (value << (32U - amount));
}

static uint32_t read_be32(const uint8_t* bytes)
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

static void write_be32(uint8_t* bytes, uint32_t value)
{
    bytes[0] = (uint8_t)(value >> 24);
    bytes[1] = (uint8_t)(value >> 16);
    bytes[2] = (uint8_t)(value >> 8);
    bytes[3] = (uint8_t)value;
}

static void sha256_transform(sha256_context* context, const uint8_t* block)
{
    uint32_t words[64];
    for (size_t i = 0; i < 16; ++i) words[i] = read_be32(block + i * 4U);
    for (size_t i = 16; i < 64; ++i) {
        const uint32_t s0 = rotate_right(words[i - 15], 7) ^ rotate_right(words[i - 15], 18) ^ (words[i - 15] >> 3);
        const uint32_t s1 = rotate_right(words[i - 2], 17) ^ rotate_right(words[i - 2], 19) ^ (words[i - 2] >> 10);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }

    uint32_t a = context->state[0];
    uint32_t b = context->state[1];
    uint32_t c = context->state[2];
    uint32_t d = context->state[3];
    uint32_t e = context->state[4];
    uint32_t f = context->state[5];
    uint32_t g = context->state[6];
    uint32_t h = context->state[7];
    for (size_t i = 0; i < 64; ++i) {
        const uint32_t sum1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        const uint32_t choose = (e & f) ^ (~e & g);
        const uint32_t temp1 = h + sum1 + choose + round_constants[i] + words[i];
        const uint32_t sum0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        const uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t temp2 = sum0 + majority;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    context->state[0] += a; context->state[1] += b;
    context->state[2] += c; context->state[3] += d;
    context->state[4] += e; context->state[5] += f;
    context->state[6] += g; context->state[7] += h;
}

static void sha256_init(sha256_context* context)
{
    static const uint32_t initial_state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    memcpy(context->state, initial_state, sizeof(initial_state));
    context->bit_count = 0;
    context->used = 0;
}

static void sha256_update(sha256_context* context, const uint8_t* data, size_t length)
{
    context->bit_count += (uint64_t)length * 8U;
    while (length > 0) {
        size_t available = sizeof(context->block) - context->used;
        size_t amount = length < available ? length : available;
        memcpy(context->block + context->used, data, amount);
        context->used += amount;
        data += amount;
        length -= amount;
        if (context->used == sizeof(context->block)) {
            sha256_transform(context, context->block);
            context->used = 0;
        }
    }
}

static void sha256_finish(sha256_context* context, uint8_t digest[32])
{
    const uint64_t original_bit_count = context->bit_count;
    uint8_t one = 0x80;
    sha256_update(context, &one, 1);
    uint8_t zero = 0;
    while (context->used != 56) sha256_update(context, &zero, 1);
    uint8_t encoded_length[8];
    for (size_t i = 0; i < 8; ++i) encoded_length[i] = (uint8_t)(original_bit_count >> (56U - 8U * (unsigned)i));
    sha256_update(context, encoded_length, sizeof(encoded_length));
    for (size_t i = 0; i < 8; ++i) write_be32(digest + i * 4U, context->state[i]);
}

static int hash_file_descriptor(int fd, char output[65])
{
    sha256_context context;
    sha256_init(&context);
    uint8_t buffer[128U * 1024U];
    off_t offset = 0;
    for (;;) {
        ssize_t amount = pread(fd, buffer, sizeof(buffer), offset);
        if (amount < 0 && errno == EINTR) continue;
        if (amount < 0) return -1;
        if (amount == 0) break;
        sha256_update(&context, buffer, (size_t)amount);
        offset += amount;
    }
    uint8_t digest[32];
    sha256_finish(&context, digest);
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(digest); ++i) {
        output[i * 2U] = digits[digest[i] >> 4];
        output[i * 2U + 1U] = digits[digest[i] & 15U];
    }
    output[64] = '\0';
    return 0;
}

static int compare_signatures(const void* left, const void* right)
{
    return strcmp(((const signature_entry*)left)->hash, ((const signature_entry*)right)->hash);
}

static int load_signatures(const char* path)
{
    FILE* input = fopen(path, "r");
    if (input == NULL) return -1;
    size_t capacity = 0;
    char* line = NULL;
    size_t line_capacity = 0;
    while (getline(&line, &line_capacity, input) >= 0) {
        char* start = line;
        while (*start == ' ' || *start == '\t') ++start;
        if (strlen(start) < 64) continue;
        int valid = 1;
        for (size_t i = 0; i < 64; ++i) {
            const char ch = start[i];
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))) {
                valid = 0;
                break;
            }
        }
        if (!valid || (start[64] != ' ' && start[64] != '\t' && start[64] != '|')) continue;
        if (signature_count == capacity) {
            const size_t new_capacity = capacity == 0 ? 1024 : capacity * 2;
            signature_entry* expanded = realloc(signatures, new_capacity * sizeof(*signatures));
            if (expanded == NULL) {
                free(line);
                fclose(input);
                return -1;
            }
            signatures = expanded;
            capacity = new_capacity;
        }
        memcpy(signatures[signature_count].hash, start, 64);
        signatures[signature_count].hash[64] = '\0';
        for (size_t i = 0; i < 64; ++i) {
            if (signatures[signature_count].hash[i] >= 'A' && signatures[signature_count].hash[i] <= 'F')
                signatures[signature_count].hash[i] = (char)(signatures[signature_count].hash[i] + ('a' - 'A'));
        }
        ++signature_count;
    }
    free(line);
    if (ferror(input)) {
        fclose(input);
        return -1;
    }
    fclose(input);
    qsort(signatures, signature_count, sizeof(*signatures), compare_signatures);
    return 0;
}

static int is_known_bad(const char* hash)
{
    if (signature_count == 0) return 0;
    signature_entry key;
    memcpy(key.hash, hash, 65);
    return bsearch(&key, signatures, signature_count, sizeof(*signatures), compare_signatures) != NULL;
}

static void handle_signal(int signal_number)
{
    (void)signal_number;
    stop_requested = 1;
}

static void event_path(int fd, char* output, size_t capacity)
{
    char link_path[64];
    snprintf(link_path, sizeof(link_path), "/proc/self/fd/%d", fd);
    ssize_t length = readlink(link_path, output, capacity - 1);
    if (length < 0) output[0] = '\0';
    else output[length] = '\0';
}

static int respond_to_event(int fan_fd, const struct fanotify_event_metadata* event)
{
    if (event->fd < 0) return 0;
    struct stat status;
    int deny = 0;
    char hash[65] = {0};
    char path[4096] = {0};
    event_path(event->fd, path, sizeof(path));
    if (fstat(event->fd, &status) != 0) {
        fprintf(stderr, "Aegis: не удалось проверить файл %s: %s\n", path[0] ? path : "(путь неизвестен)", strerror(errno));
        deny = 1;
    } else if (S_ISREG(status.st_mode) && hash_file_descriptor(event->fd, hash) != 0) {
        fprintf(stderr, "Aegis: не удалось прочитать файл %s: %s\n", path[0] ? path : "(путь неизвестен)", strerror(errno));
        deny = 1;
    } else if (S_ISREG(status.st_mode) && is_known_bad(hash)) {
        fprintf(stderr, "Aegis: заблокирован файл %s (SHA-256 %s)\n", path, hash);
        deny = 1;
    }

    struct fanotify_response response;
    response.fd = event->fd;
    response.response = deny ? FAN_DENY : FAN_ALLOW;
    ssize_t written;
    do {
        written = write(fan_fd, &response, sizeof(response));
    } while (written < 0 && errno == EINTR);
    close(event->fd);
    return written == (ssize_t)sizeof(response) ? 0 : -1;
}

static void usage(const char* executable)
{
    fprintf(stderr, "Использование: %s <точка-монтирования> <sha256.txt>\n", executable);
    fprintf(stderr, "Нужны CAP_SYS_ADMIN и права на чтение базы. События без SHA-256 в базе разрешаются.\n");
}

static int run_sha256_self_test(void)
{
    static const char input[] = "abc";
    static const char expected[] = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    sha256_context context;
    sha256_init(&context);
    sha256_update(&context, (const uint8_t*)input, sizeof(input) - 1);
    uint8_t digest[32];
    sha256_finish(&context, digest);
    char actual[65];
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(digest); ++i) {
        actual[i * 2U] = digits[digest[i] >> 4];
        actual[i * 2U + 1U] = digits[digest[i] & 15U];
    }
    actual[64] = '\0';
    if (strcmp(actual, expected) != 0) {
        fprintf(stderr, "SHA-256 самопроверка не пройдена: %s\n", actual);
        return 1;
    }
    puts("SHA-256 самопроверка пройдена.");
    return 0;
}

int main(int argc, char** argv)
{
    if (argc == 2 && strcmp(argv[1], "--self-test") == 0) return run_sha256_self_test();
    if (argc != 3) {
        usage(argv[0]);
        return 2;
    }
    if (load_signatures(argv[2]) != 0) {
        fprintf(stderr, "Aegis: не удалось загрузить базу %s: %s\n", argv[2], strerror(errno));
        free(signatures);
        return 1;
    }

    const int fan_fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC, O_RDONLY | O_LARGEFILE | O_CLOEXEC);
    if (fan_fd < 0) {
        fprintf(stderr, "Aegis: fanotify_init не выполнен: %s\n", strerror(errno));
        free(signatures);
        return 1;
    }
    const uint64_t permission_events = FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM;
    if (fanotify_mark(fan_fd, FAN_MARK_ADD | FAN_MARK_MOUNT, permission_events, AT_FDCWD, argv[1]) != 0) {
        fprintf(stderr, "Aegis: не удалось установить fanotify на %s: %s\n", argv[1], strerror(errno));
        close(fan_fd);
        free(signatures);
        return 1;
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);
    printf("Aegis: fanotify наблюдает за %s; загружено SHA-256: %zu\n", argv[1], signature_count);
    fflush(stdout);

    uint8_t buffer[EVENT_BUFFER_SIZE];
    while (!stop_requested) {
        ssize_t length = read(fan_fd, buffer, sizeof(buffer));
        if (length < 0 && errno == EINTR) continue;
        if (length < 0) {
            if (!stop_requested) fprintf(stderr, "Aegis: чтение событий завершилось ошибкой: %s\n", strerror(errno));
            break;
        }
        if (length == 0) continue;
        struct fanotify_event_metadata* event = (struct fanotify_event_metadata*)buffer;
        while (FAN_EVENT_OK(event, length)) {
            if (event->vers != FANOTIFY_METADATA_VERSION) {
                fprintf(stderr, "Aegis: версия fanotify metadata не совпадает.\n");
                stop_requested = 1;
                break;
            }
            if (event->mask & FAN_Q_OVERFLOW) {
                fprintf(stderr, "Aegis: переполнена очередь событий; требуется проверка системы.\n");
            } else if (event->mask & permission_events) {
                if (respond_to_event(fan_fd, event) != 0) {
                    fprintf(stderr, "Aegis: не удалось передать решение ядру: %s\n", strerror(errno));
                    stop_requested = 1;
                }
            } else if (event->fd >= 0) {
                close(event->fd);
            }
            event = FAN_EVENT_NEXT(event, length);
        }
    }

    close(fan_fd);
    free(signatures);
    return 0;
}
