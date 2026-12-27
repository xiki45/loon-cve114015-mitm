#include "../src/CVE114015TLSServerCore.mm"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <stdio.h>
#include <string>
#include <vector>

static bool PutU24(std::vector<unsigned char> &out, size_t value)
{
    if (value > 0xffffffU)
        return false;
    out.push_back(static_cast<unsigned char>((value >> 16) & 0xffU));
    out.push_back(static_cast<unsigned char>((value >> 8) & 0xffU));
    out.push_back(static_cast<unsigned char>(value & 0xffU));
    return true;
}

static bool ReadU24(const unsigned char *data, size_t size, size_t &position,
    size_t &value)
{
    if (position + 3 > size)
        return false;
    value = (static_cast<size_t>(data[position]) << 16)
        | (static_cast<size_t>(data[position + 1]) << 8)
        | data[position + 2];
    position += 3;
    return true;
}

static X509 *CreateExampleCertificate()
{
    EVP_PKEY_CTX *keyContext = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY *key = nullptr;
    if (keyContext == nullptr || EVP_PKEY_keygen_init(keyContext) <= 0
        || EVP_PKEY_CTX_set_rsa_keygen_bits(keyContext, 2048) <= 0
        || EVP_PKEY_keygen(keyContext, &key) <= 0) {
        EVP_PKEY_CTX_free(keyContext);
        return nullptr;
    }
    EVP_PKEY_CTX_free(keyContext);

    X509 *certificate = X509_new_ex(nullptr, nullptr);
    X509_NAME *name = X509_get_subject_name(certificate);
    X509_set_version(certificate, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(certificate), 7);
    X509_gmtime_adj(X509_getm_notBefore(certificate), -3600);
    X509_gmtime_adj(X509_getm_notAfter(certificate), 86400);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char *>("example.com"), -1, -1, 0);
    X509_set_issuer_name(certificate, name);
    X509_set_pubkey(certificate, key);

    X509V3_CTX extensionContext;
    X509V3_set_ctx_nodb(&extensionContext);
    X509V3_set_ctx(&extensionContext, certificate, certificate, nullptr,
        nullptr, 0);
    X509_EXTENSION *san = X509V3_EXT_conf_nid(nullptr, &extensionContext,
        NID_subject_alt_name, "DNS:example.com");
    if (san != nullptr)
        X509_add_ext(certificate, san, -1);
    X509_EXTENSION_free(san);
    X509_sign(certificate, key, EVP_sha256());
    EVP_PKEY_free(key);
    return certificate;
}

static NSData *SerializeCertificate(X509 *certificate)
{
    unsigned char *buffer = nullptr;
    int length = i2d_X509(certificate, &buffer);
    if (length <= 0)
        return nil;
    NSData *data = [NSData dataWithBytes:buffer length:length];
    OPENSSL_free(buffer);
    return data;
}

static bool DrainBIO(BIO *bio, std::string &output)
{
    const size_t pending = BIO_ctrl_pending(bio);
    if (pending == 0)
        return true;
    std::vector<unsigned char> buffer(pending);
    size_t readBytes = 0;
    if (BIO_read_ex(bio, buffer.data(), buffer.size(), &readBytes) != 1)
        return false;
    output.append(reinterpret_cast<const char *>(buffer.data()), readBytes);
    return true;
}

static bool WriteBIO(BIO *bio, const std::string &input)
{
    size_t written = 0;
    return BIO_write_ex(bio, input.data(), input.size(), &written) == 1
        && written == input.size();
}

static bool ExtractCertificateMessage(const std::string &flight,
    std::vector<std::vector<unsigned char>> &certificates)
{
    std::vector<unsigned char> handshake;
    size_t recordPosition = 0;
    while (recordPosition + 5 <= flight.size()) {
        const unsigned char *record =
            reinterpret_cast<const unsigned char *>(flight.data())
            + recordPosition;
        const unsigned char type = record[0];
        const size_t length = (static_cast<size_t>(record[3]) << 8)
            | record[4];
        recordPosition += 5;
        if (recordPosition + length > flight.size())
            return false;
        if (type == 22) {
            handshake.insert(handshake.end(), record + 5, record + 5 + length);
        } else if (type == 20) {
            break;
        }
        recordPosition += length;
    }

    size_t position = 0;
    while (position + 4 <= handshake.size()) {
        const unsigned char messageType = handshake[position];
        const size_t length = (static_cast<size_t>(handshake[position + 1])
            << 16)
            | (static_cast<size_t>(handshake[position + 2]) << 8)
            | handshake[position + 3];
        position += 4;
        if (position + length > handshake.size())
            return false;
        if (messageType == 11) {
            size_t cursor = 0;
            size_t listLength = 0;
            if (!ReadU24(handshake.data() + position, length, cursor,
                    listLength)
                || cursor + listLength != length)
                return false;
            while (cursor < length) {
                size_t certificateLength = 0;
                if (!ReadU24(handshake.data() + position, length, cursor,
                        certificateLength)
                    || cursor + certificateLength > length)
                    return false;
                certificates.emplace_back(
                    handshake.begin() + position + cursor,
                    handshake.begin() + position + cursor
                        + certificateLength);
                cursor += certificateLength;
            }
            return certificates.size() > 0;
        }
        position += length;
    }
    return false;
}

int main()
{
    @autoreleasepool {
        X509 *example = CreateExampleCertificate();
        NSData *exampleDER = SerializeCertificate(example);
        X509_free(example);
        if (exampleDER.length == 0) {
            fprintf(stderr, "failed to create example certificate\n");
            return 1;
        }

        CVE114015TLSServerCore *server =
            [[CVE114015TLSServerCore alloc]
                initWithServerName:@"example.com"
                enableH2:NO
                realChain:@[exampleDER]];
        if (server == nil) {
            fprintf(stderr, "failed to create CVE TLS server\n");
            return 2;
        }

        SSL_CTX *clientContext = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_max_proto_version(clientContext, TLS1_2_VERSION);
        SSL_CTX_set_verify(clientContext, SSL_VERIFY_NONE, nullptr);
        SSL *client = SSL_new(clientContext);
        SSL_CTX_free(clientContext);
        BIO *clientRead = BIO_new(BIO_s_mem());
        BIO *clientWrite = BIO_new(BIO_s_mem());
        SSL_set_bio(client, clientRead, clientWrite);
        SSL_set_tlsext_host_name(client, "example.com");
        SSL_set_connect_state(client);

        std::string serverFlight;
        for (int round = 0; round < 5; round++) {
            ERR_clear_error();
            int result = SSL_connect(client);
            std::string clientFlight;
            if (!DrainBIO(clientWrite, clientFlight)) {
                fprintf(stderr, "failed to drain client BIO\n");
                return 3;
            }
            if (!clientFlight.empty()) {
                const int error = SSL_get_error(client, result);
                if (error != SSL_ERROR_WANT_READ)
                    break;
                [server receiveCiphertext:
                    [NSData dataWithBytes:clientFlight.data()
                        length:clientFlight.size()]];
            }
            [server handshake];
            NSData *outbound = [server takeCiphertext];
            if (outbound.length > 0) {
                serverFlight.append(
                    static_cast<const char *>(outbound.bytes),
                    outbound.length);
                if (server.error != nil)
                    break;
            }
            if (result > 0 || server.ready)
                break;
            if (outbound.length == 0)
                break;
            SSL_connect(client);
        }

        if (serverFlight.empty()) {
            fprintf(stderr, "server produced no TLS flight: %s\n",
                server.error.localizedDescription.UTF8String);
            return 4;
        }
        std::vector<std::vector<unsigned char>> certificates;
        if (!ExtractCertificateMessage(serverFlight, certificates)) {
            fprintf(stderr, "could not parse TLS Certificate message\n");
            return 5;
        }

        CVEAttackerIdentity *identity = CVE114015GetIdentity();
        const std::vector<unsigned char> expectedMalformed =
            identity->malformedLeaf;
        if (certificates.size() != 2
            || certificates[0] != expectedMalformed
            || certificates[1].size() != exampleDER.length
            || memcmp(certificates[1].data(), exampleDER.bytes,
                   exampleDER.length) != 0) {
            fprintf(stderr, "wire chain mismatch: entries=%zu\n",
                certificates.size());
            return 6;
        }

        const unsigned char *cursor = expectedMalformed.data();
        X509 *parsedMalformed = d2i_X509(nullptr, &cursor,
            static_cast<long>(expectedMalformed.size()));
        if (parsedMalformed != nullptr) {
            X509_free(parsedMalformed);
            fprintf(stderr, "malformed leaf unexpectedly parsed\n");
            return 7;
        }
        if (!X509_check_private_key(identity->dummyCertificate,
                identity->privateKey)) {
            fprintf(stderr, "temporary certificate does not match private key\n");
            return 8;
        }
        if (![CVE114015TLSServerCore chain:@[exampleDER]
                               matchesHost:@"example.com"]
            || [CVE114015TLSServerCore chain:@[exampleDER]
                                  matchesHost:@"wrong.example"]) {
            fprintf(stderr, "hostname matching check failed\n");
            return 9;
        }

        printf("PASS certs=%zu malformed=%zu real=%zu server_error=%s\n",
            certificates.size(), certificates[0].size(),
            certificates[1].size(),
            server.error.localizedDescription.UTF8String ?: "none");
        SSL_free(client);
        return 0;
    }
}
