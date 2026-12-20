// Universal macOS and iOS Secure Enclave BAA signing helper for imsg (RemoteBaaSigner).
//
// The SEP private key ("com.apple.IDS" referenceKey) never leaves the Secure
// Enclave. This helper fetches the cached ~100-day 2-cert BAA chain via
// DeviceIdentity.framework and delegates ECDSA-P256-SHA256 signing to the SEP.
//
// Supported hardware:
//   - Any Apple Silicon or Intel T2 Mac (Mac mini, MacBook, Mac Studio, iMac)
//     running macOS with SIP + AMFI boot-arg disabled (no jailbreak required).
//   - Any jailbroken iPhone or iPad (iOS 15-18+).
//
// Build & sign (must carry signing identifier com.apple.identityservicesd and
// binary basename "identityservicesd" so mobileactivationd permits
// DeviceIdentityIssueClientCertificateWithCompletion):
//   macOS: ./build-macos.sh
//   iOS:   ./build-ios.sh
//
// CLI usage (matches imsg::ids::RemoteBaaSigner::command):
//   ./identityservicesd certs
//   ./identityservicesd sign <base64_payload>
//   ./identityservicesd self-test
//   ./identityservicesd serve <127.0.0.1_port> <bearer_token>

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef void (*DeviceIdentityIssueFn)(
    dispatch_queue_t queue,
    NSDictionary *options,
    void (^completion)(SecKeyRef refKey, NSArray *certs, NSError *error)
);

static SecKeyRef gRefKey = NULL;
static NSData *gLeafDer = nil;
static NSData *gIntermDer = nil;

static NSString *loadSymString(void *handle, const char *name) {
    CFStringRef *sym = (CFStringRef *)dlsym(handle, name);
    if (!sym || !*sym) return nil;
    return (__bridge NSString *)(*sym);
}

static BOOL loadBaaIdentity(NSString **errOut) {
    if (gRefKey != NULL && gLeafDer != nil && gIntermDer != nil) {
        return YES;
    }
    void *handle = dlopen(
        "/System/Library/PrivateFrameworks/DeviceIdentity.framework/DeviceIdentity",
        RTLD_NOW
    );
    if (!handle) {
        if (errOut) *errOut = [NSString stringWithFormat:@"dlopen DeviceIdentity failed: %s", dlerror()];
        return NO;
    }
    DeviceIdentityIssueFn issueFn =
        (DeviceIdentityIssueFn)dlsym(handle, "DeviceIdentityIssueClientCertificateWithCompletion");
    if (!issueFn) {
        if (errOut) *errOut = @"dlsym DeviceIdentityIssueClientCertificateWithCompletion failed";
        return NO;
    }

    NSMutableDictionary *opts = [NSMutableDictionary dictionary];
    NSString *kValidity = loadSymString(handle, "kMAOptionsBAAValidity");
    NSString *kLabel = loadSymString(handle, "kMAOptionsBAAKeychainLabel");
    NSString *kOids = loadSymString(handle, "kMAOptionsBAAOIDSToInclude");
    NSString *kOidUcrt = loadSymString(handle, "kMAOptionsBAAOIDUCRTDeviceIdentifiers");
    NSString *kOidOs = loadSymString(handle, "kMAOptionsBAAOIDDeviceOSInformation");
    NSString *kOidProduct = loadSymString(handle, "kMAOptionsBAAOIDProductType");
    NSString *kOidDevIds = loadSymString(handle, "kMAOptionsBAAOIDDeviceIdentifiers");

    if (kValidity) opts[kValidity] = @(144000);
    if (kLabel) opts[kLabel] = @"com.apple.IDS";
    if (kOids) {
        NSMutableArray *oids = [NSMutableArray array];
        if (kOidUcrt) [oids addObject:kOidUcrt];
        if (kOidOs) [oids addObject:kOidOs];
        if (kOidProduct) [oids addObject:kOidProduct];
        if (kOidDevIds) [oids addObject:kOidDevIds];
        if (oids.count > 0) opts[kOids] = oids;
    }

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block SecKeyRef outKey = NULL;
    __block NSArray *outCerts = nil;
    __block NSError *outErr = nil;

    issueFn(
        dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0),
        opts,
        ^(SecKeyRef refKey, NSArray *certs, NSError *error) {
            if (refKey) outKey = (SecKeyRef)CFRetain(refKey);
            outCerts = certs;
            outErr = error;
            dispatch_semaphore_signal(sem);
        }
    );

    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC)) != 0) {
        if (errOut) *errOut = @"DeviceIdentityIssueClientCertificateWithCompletion timed out";
        return NO;
    }
    if (outErr || !outKey || outCerts.count < 2) {
        if (errOut) *errOut = [NSString stringWithFormat:@"DeviceIdentity error: %@ (certs=%lu)",
                               outErr, (unsigned long)outCerts.count];
        if (outKey) CFRelease(outKey);
        return NO;
    }

    SecCertificateRef leafRef = (__bridge SecCertificateRef)outCerts[0];
    SecCertificateRef intermRef = (__bridge SecCertificateRef)outCerts[1];
    gLeafDer = (__bridge_transfer NSData *)SecCertificateCopyData(leafRef);
    gIntermDer = (__bridge_transfer NSData *)SecCertificateCopyData(intermRef);
    gRefKey = outKey;
    return YES;
}

static NSData *signPayload(NSData *payload, NSString **errOut) {
    if (!loadBaaIdentity(errOut)) {
        return nil;
    }
    CFErrorRef cfErr = NULL;
    NSData *sig = (__bridge_transfer NSData *)SecKeyCreateSignature(
        gRefKey,
        kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
        (__bridge CFDataRef)payload,
        &cfErr
    );
    if (!sig || cfErr) {
        NSError *err = (__bridge_transfer NSError *)cfErr;
        if (errOut) *errOut = [NSString stringWithFormat:@"SecKeyCreateSignature failed: %@", err];
        return nil;
    }
    return sig;
}

static NSString *certsJson(NSString **errOut) {
    if (!loadBaaIdentity(errOut)) return nil;
    NSDictionary *obj = @{
        @"leaf_der_b64": [gLeafDer base64EncodedStringWithOptions:0],
        @"intermediate_der_b64": [gIntermDer base64EncodedStringWithOptions:0],
    };
    NSData *json = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
    return [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
}

static NSString *signJsonForB64(NSString *dataB64, NSString **errOut) {
    NSData *payload = [[NSData alloc] initWithBase64EncodedString:dataB64 options:0];
    if (!payload) {
        if (errOut) *errOut = @"invalid base64 payload";
        return nil;
    }
    NSData *sig = signPayload(payload, errOut);
    if (!sig) return nil;
    NSDictionary *obj = @{
        @"sig_der_b64": [sig base64EncodedStringWithOptions:0],
    };
    NSData *json = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
    return [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
}

static void sendHttp(int fd, int status, const char *statusText, NSString *body) {
    NSData *bodyData = [body dataUsingEncoding:NSUTF8StringEncoding];
    NSString *hdr = [NSString stringWithFormat:
        @"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
        status, statusText, (unsigned long)bodyData.length];
    NSData *hdrData = [hdr dataUsingEncoding:NSUTF8StringEncoding];
    write(fd, hdrData.bytes, hdrData.length);
    write(fd, bodyData.bytes, bodyData.length);
}

static BOOL ctEqual(NSString *a, NSString *b) {
    NSData *da = [a dataUsingEncoding:NSUTF8StringEncoding];
    NSData *db = [b dataUsingEncoding:NSUTF8StringEncoding];
    if (da.length != db.length) return NO;
    const uint8_t *pa = da.bytes;
    const uint8_t *pb = db.bytes;
    uint8_t diff = 0;
    for (NSUInteger i = 0; i < da.length; i++) diff |= pa[i] ^ pb[i];
    return diff == 0;
}

static int runServer(int port, NSString *token) {
    NSString *err = nil;
    if (!loadBaaIdentity(&err)) {
        fprintf(stderr, "startup error: %s\n", err.UTF8String);
        return 1;
    }

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(srv);
        return 1;
    }
    if (listen(srv, 16) < 0) {
        perror("listen");
        close(srv);
        return 1;
    }
    fprintf(stderr, "baa-signer listening on 127.0.0.1:%d\n", port);
    fflush(stderr);

    NSString *expectedAuth = [NSString stringWithFormat:@"Bearer %@", token];
    for (;;) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) continue;
        @autoreleasepool {
            NSMutableData *reqBuf = [NSMutableData data];
            char chunk[4096];
            NSRange sep = NSMakeRange(NSNotFound, 0);
            NSUInteger contentLen = 0;
            while (reqBuf.length < 1024 * 1024) {
                ssize_t n = read(cfd, chunk, sizeof(chunk));
                if (n <= 0) break;
                [reqBuf appendBytes:chunk length:(NSUInteger)n];
                if (sep.location == NSNotFound) {
                    NSData *crlf2 = [NSData dataWithBytes:"\r\n\r\n" length:4];
                    sep = [reqBuf rangeOfData:crlf2 options:0 range:NSMakeRange(0, reqBuf.length)];
                    if (sep.location != NSNotFound) {
                        NSString *hdrStr = [[NSString alloc]
                            initWithData:[reqBuf subdataWithRange:NSMakeRange(0, sep.location)]
                                encoding:NSUTF8StringEncoding];
                        for (NSString *line in [hdrStr componentsSeparatedByString:@"\r\n"]) {
                            if ([[line lowercaseString] hasPrefix:@"content-length:"]) {
                                contentLen = (NSUInteger)[[line substringFromIndex:15] integerValue];
                            }
                        }
                    }
                }
                if (sep.location != NSNotFound && reqBuf.length >= sep.location + 4 + contentLen) {
                    break;
                }
            }
            if (sep.location == NSNotFound) {
                sendHttp(cfd, 400, "Bad Request", @"{\"error\":\"malformed request\"}");
                close(cfd);
                continue;
            }
            NSString *hdrStr = [[NSString alloc]
                initWithData:[reqBuf subdataWithRange:NSMakeRange(0, sep.location)]
                    encoding:NSUTF8StringEncoding];
            NSArray<NSString *> *lines = [hdrStr componentsSeparatedByString:@"\r\n"];
            NSString *reqLine = lines.firstObject ?: @"";
            NSString *authHdr = nil;
            for (NSString *line in lines) {
                if ([[line lowercaseString] hasPrefix:@"authorization:"]) {
                    authHdr = [[line substringFromIndex:14]
                        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                }
            }
            if (!authHdr || !ctEqual(authHdr, expectedAuth)) {
                sendHttp(cfd, 401, "Unauthorized", @"{\"error\":\"unauthorized\"}");
                close(cfd);
                continue;
            }
            if ([reqLine hasPrefix:@"GET /certs "]) {
                NSString *cErr = nil;
                NSString *body = certsJson(&cErr);
                if (body) sendHttp(cfd, 200, "OK", body);
                else sendHttp(cfd, 500, "Internal Server Error", @"{\"error\":\"cert load failed\"}");
            } else if ([reqLine hasPrefix:@"POST /sign "]) {
                NSData *bodyData = [reqBuf subdataWithRange:NSMakeRange(sep.location + 4, contentLen)];
                NSDictionary *parsed = [NSJSONSerialization JSONObjectWithData:bodyData options:0 error:nil];
                NSString *dataB64 = [parsed isKindOfClass:[NSDictionary class]] ? parsed[@"data_b64"] : nil;
                if (![dataB64 isKindOfClass:[NSString class]]) {
                    sendHttp(cfd, 400, "Bad Request", @"{\"error\":\"missing data_b64\"}");
                } else {
                    NSString *sErr = nil;
                    NSString *resp = signJsonForB64(dataB64, &sErr);
                    if (resp) sendHttp(cfd, 200, "OK", resp);
                    else sendHttp(cfd, 500, "Internal Server Error", @"{\"error\":\"sign failed\"}");
                }
            } else {
                sendHttp(cfd, 404, "Not Found", @"{\"error\":\"not found\"}");
            }
        }
        close(cfd);
    }
    return 0;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            fprintf(stderr, "usage: %s certs | sign <data_b64> | self-test | serve <port> <bearer_token>\n", argv[0]);
            return 64;
        }
        NSString *cmd = [NSString stringWithUTF8String:argv[1]];
        NSString *err = nil;

        if ([cmd isEqualToString:@"certs"]) {
            NSString *json = certsJson(&err);
            if (!json) {
                fprintf(stderr, "error: %s\n", err.UTF8String);
                return 1;
            }
            printf("%s\n", json.UTF8String);
            return 0;
        }
        if ([cmd isEqualToString:@"sign"]) {
            if (argc < 3) {
                fprintf(stderr, "usage: %s sign <data_b64>\n", argv[0]);
                return 64;
            }
            NSString *json = signJsonForB64([NSString stringWithUTF8String:argv[2]], &err);
            if (!json) {
                fprintf(stderr, "error: %s\n", err.UTF8String);
                return 1;
            }
            printf("%s\n", json.UTF8String);
            return 0;
        }
        if ([cmd isEqualToString:@"self-test"]) {
            if (!loadBaaIdentity(&err)) {
                fprintf(stderr, "error: %s\n", err.UTF8String);
                return 1;
            }
            NSData *probe = [@"baa-self-test" dataUsingEncoding:NSUTF8StringEncoding];
            NSData *sig = signPayload(probe, &err);
            if (!sig) {
                fprintf(stderr, "error: %s\n", err.UTF8String);
                return 1;
            }
            SecKeyRef pubKey = SecKeyCopyPublicKey(gRefKey);
            Boolean ok = SecKeyVerifySignature(
                pubKey,
                kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                (__bridge CFDataRef)probe,
                (__bridge CFDataRef)sig,
                NULL
            );
            if (pubKey) CFRelease(pubKey);
            printf("{\"leaf_bytes\":%lu,\"intermediate_bytes\":%lu,\"sig_bytes\":%lu,\"verified\":%s}\n",
                   (unsigned long)gLeafDer.length,
                   (unsigned long)gIntermDer.length,
                   (unsigned long)sig.length,
                   ok ? "true" : "false");
            return ok ? 0 : 1;
        }
        if ([cmd isEqualToString:@"serve"]) {
            if (argc < 4) {
                fprintf(stderr, "usage: %s serve <port> <bearer_token>\n", argv[0]);
                return 64;
            }
            int port = atoi(argv[2]);
            if (port <= 0 || port > 65535) {
                fprintf(stderr, "invalid port\n");
                return 64;
            }
            return runServer(port, [NSString stringWithUTF8String:argv[3]]);
        }
        fprintf(stderr, "unknown command: %s\n", argv[1]);
        return 64;
    }
}
