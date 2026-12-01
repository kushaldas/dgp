/* DGP TPM2 cache-key helper, deliberately without setuid or filesystem writes.
 * argv selects seal/unseal and an administrator-configured TCTI. stdin contains
 * one authorization-length byte, up to 32 authorization bytes, and either the
 * 32-byte key or a TPM2B_PRIVATE + TPM2B_PUBLIC marshaled blob. stdout contains
 * only that sealed blob or recovered key. All input is bounded before TPM I/O.
 *
 * A reproducible owner-hierarchy storage primary binds fixedTPM/fixedParent
 * children to this TPM. A salted HMAC session encrypts sensitive command and
 * response parameters; the optional PIN is never sent as plaintext TPM auth.
 * Only handles created in this ESAPI context are flushed, including on failure.
 */
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/resource.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_tctildr.h>

#define TRY(call) do { rc = (call); if (rc != TSS2_RC_SUCCESS) goto done; } while (0)

int main(int argc, char **argv) {
    struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core) != 0) return 1;
    if (argc != 3 || (strcmp(argv[1], "seal") && strcmp(argv[1], "unseal"))) return 1;
    int sealing = !strcmp(argv[1], "seal"), result = 1;
    unsigned char input[8192] = {0}, output[4096] = {0};
    size_t length = fread(input, 1, sizeof(input), stdin), offset = 0;
    if (ferror(stdin) || length == sizeof(input) || length < 1 || input[0] > 32 || length < (size_t)input[0] + 1) return 1;
    TPM2B_AUTH auth = {.size = input[0]};
    memcpy(auth.buffer, input + 1, auth.size);
    size_t start = (size_t)auth.size + 1;
    if (sealing && length != start + 32) return 1;
    TSS2_TCTI_CONTEXT *tcti = NULL;
    ESYS_CONTEXT *esys = NULL;
    ESYS_TR parent = ESYS_TR_NONE, child = ESYS_TR_NONE, session = ESYS_TR_NONE;
    TPM2B_PUBLIC *public = NULL;
    TPM2B_PRIVATE *private = NULL;
    TPM2B_SENSITIVE_DATA *secret = NULL;
    TPM2B_CREATION_DATA *creation = NULL;
    TPM2B_DIGEST *hash = NULL;
    TPMT_TK_CREATION *ticket = NULL;
    TPM2B_DATA outside = {0};
    TPML_PCR_SELECTION pcrs = {0};
    TPM2B_SENSITIVE_CREATE sensitive = {0};
    TPM2B_PUBLIC primary = {.publicArea = {
        .type = TPM2_ALG_RSA, .nameAlg = TPM2_ALG_SHA256,
        .objectAttributes = TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT | TPMA_OBJECT_FIXEDTPM |
            TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_NODA,
        .parameters.rsaDetail = {
            .symmetric = {.algorithm = TPM2_ALG_AES, .keyBits.aes = 128, .mode.aes = TPM2_ALG_CFB},
            .scheme.scheme = TPM2_ALG_NULL, .keyBits = 2048, .exponent = 0
        }
    }};
    TSS2_RC rc = Tss2_TctiLdr_Initialize(argv[2], &tcti);
    if (rc != TSS2_RC_SUCCESS) { result = 3; goto done; }
    TRY(Esys_Initialize(&esys, tcti, NULL));
    /* The empty owner authorization matches a normally provisioned host TPM.
     * A nonempty hierarchy authorization fails rather than changing the TPM. */
    TRY(Esys_CreatePrimary(esys, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
        &sensitive, &primary, &outside, &pcrs, &parent, &public, &creation, &hash, &ticket));
    Esys_Free(public); public = NULL;
    Esys_Free(creation); creation = NULL;
    Esys_Free(hash); hash = NULL;
    Esys_Free(ticket); ticket = NULL;
    TPMT_SYM_DEF symmetric = {.algorithm = TPM2_ALG_AES, .keyBits.aes = 128, .mode.aes = TPM2_ALG_CFB};
    /* Salt encrypted to our storage primary protects the key on the TPM bus. */
    TRY(Esys_StartAuthSession(esys, parent, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        NULL, TPM2_SE_HMAC, &symmetric, TPM2_ALG_SHA256, &session));
    if (sealing) {
        TRY(Esys_TRSess_SetAttributes(esys, session, TPMA_SESSION_CONTINUESESSION | TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT, 0xff));
        /* Keep dictionary-attack protection enabled on the sealed object. */
        TPM2B_PUBLIC template = {.publicArea = {
            .type = TPM2_ALG_KEYEDHASH, .nameAlg = TPM2_ALG_SHA256,
            .objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_USERWITHAUTH,
            .parameters.keyedHashDetail.scheme.scheme = TPM2_ALG_NULL
        }};
        sensitive.sensitive.userAuth = auth;
        sensitive.sensitive.data.size = 32;
        memcpy(sensitive.sensitive.data.buffer, input + start, 32);
        TRY(Esys_Create(esys, parent, session, ESYS_TR_NONE, ESYS_TR_NONE, &sensitive, &template,
            &outside, &pcrs, &private, &public, &creation, &hash, &ticket));
        TRY(Tss2_MU_TPM2B_PRIVATE_Marshal(private, output, sizeof(output), &offset));
        TRY(Tss2_MU_TPM2B_PUBLIC_Marshal(public, output, sizeof(output), &offset));
    } else {
        TPM2B_PRIVATE saved_private = {0};
        TPM2B_PUBLIC saved_public = {0};
        offset = start;
        TRY(Tss2_MU_TPM2B_PRIVATE_Unmarshal(input, length, &offset, &saved_private));
        TRY(Tss2_MU_TPM2B_PUBLIC_Unmarshal(input, length, &offset, &saved_public));
        if (offset != length) goto done;
        TRY(Esys_Load(esys, parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &saved_private, &saved_public, &child));
        TRY(Esys_TR_SetAuth(esys, child, &auth));
        TRY(Esys_TRSess_SetAttributes(esys, session, TPMA_SESSION_CONTINUESESSION | TPMA_SESSION_ENCRYPT, 0xff));
        TRY(Esys_Unseal(esys, child, session, ESYS_TR_NONE, ESYS_TR_NONE, &secret));
        if (secret->size != 32) goto done;
        memcpy(output, secret->buffer, 32);
        offset = 32;
    }
    result = fwrite(output, 1, offset, stdout) == offset && fflush(stdout) == 0 ? 0 : 1;
done:
    /* Never use global flushes: other host applications share this TPM. */
    if (esys) {
        if (session != ESYS_TR_NONE) Esys_FlushContext(esys, session);
        if (child != ESYS_TR_NONE) Esys_FlushContext(esys, child);
        if (parent != ESYS_TR_NONE) Esys_FlushContext(esys, parent);
        Esys_Finalize(&esys);
    }
    Tss2_TctiLdr_Finalize(&tcti);
    explicit_bzero(input, sizeof(input));
    explicit_bzero(output, sizeof(output));
    explicit_bzero(&sensitive, sizeof(sensitive));
    explicit_bzero(&auth, sizeof(auth));
    if (secret) explicit_bzero(secret, sizeof(*secret));
    Esys_Free(secret); Esys_Free(private); Esys_Free(public);
    Esys_Free(creation); Esys_Free(hash); Esys_Free(ticket);
    if (result) fprintf(stderr, "DGP TPM operation failed (0x%08x).\n", rc);
    return result;
}
