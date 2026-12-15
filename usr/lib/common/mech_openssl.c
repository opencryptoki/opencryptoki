/*
 * COPYRIGHT (c) International Business Machines Corp. 2021
 *
 * This program is provided under the terms of the Common Public License,
 * version 1.0 (CPL-1.0). Any use, reproduction or distribution for this
 * software constitutes recipient's acceptance of CPL-1.0 terms which can be
 * found in the file LICENSE file or at
 * https://opensource.org/licenses/cpl1.0.php
 */


#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include <openssl/opensslv.h>

#include "pkcs11types.h"
#include "defs.h"
#include "host_defs.h"
#include "h_extern.h"
#include "tok_spec_struct.h"
#include "trace.h"
#include "ec_defs.h"
#include "attributes.h"
#include "p11util.h"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/sha.h>
#include <openssl/cmac.h>
#include <openssl/des.h>
#if OPENSSL_VERSION_PREREQ(3, 0)
#include <openssl/core_names.h>
#include <openssl/param_build.h>

#define SN_Ed25519    "Ed25519"
#define SN_Ed25519ph  "Ed25519ph"
#define SN_Ed25519ctx "Ed25519ctx"
#define SN_Ed448      "Ed448"
#define SN_Ed448ph    "Ed448ph"

#ifndef OSSL_PKEY_PARAM_ML_DSA_SEED
    #define OSSL_PKEY_PARAM_ML_DSA_SEED "seed"
#endif
#ifndef OSSL_PKEY_PARAM_ML_KEM_SEED
    #define OSSL_PKEY_PARAM_ML_KEM_SEED "seed"
#endif
#endif

void openssl_free_ex_data(OBJECT *obj, void *ex_data, size_t ex_data_len)
{
    struct openssl_ex_data *data = ex_data;

    if (ex_data == NULL || ex_data_len < sizeof(struct openssl_ex_data))
        return;

    if (data->pkey != NULL) {
        EVP_PKEY_free(data->pkey);
        data->pkey = NULL;
    }

    free(data);
    obj->ex_data = NULL;
    obj->ex_data_len = 0;
}

CK_RV openssl_reload_ex_data(OBJECT *obj, void *ex_data, size_t ex_data_len)
{
    if (obj->ex_data_free != NULL)
        obj->ex_data_free(obj, ex_data, ex_data_len);
    return CKR_OK;
}

/*
 * Gets the attached OpenSSL ex_data from the key object. If no ex_data is
 * attached yet, then a WRITE lock is obtained, the ex_data is allocated in the
 * specified size, and the ex_data is returned. If the ex_data is already
 * attached, the need_wr_lock routine is called to determine if a WRTE lock is
 * needed. If the need_wr_lock routine returns TRUE, a WRITE lock is obtained,
 * else, or if no need_wr_lock routine is specified, a READ lock is obtained
 * and the ex_data is returned. The caller must release ex-data lock when
 * finished working with it.
 */
CK_RV openssl_get_ex_data(OBJECT *obj, void **ex_data, size_t ex_data_len,
                          CK_BBOOL (*need_wr_lock)(OBJECT *obj,
                                                   void *ex_data,
                                                   size_t ex_data_len),
                          void (*ex_data_free)(struct _OBJECT *obj,
                                               void *ex_data,
                                               size_t ex_data_len))
{
    CK_RV rc;

    rc = object_ex_data_lock(obj, READ_LOCK);
    if (rc != CKR_OK)
        return rc;

    if (obj->ex_data != NULL &&
        obj->ex_data_len >= ex_data_len &&
        (need_wr_lock == NULL ||
         need_wr_lock(obj, obj->ex_data, obj->ex_data_len) == FALSE)) {
        *ex_data = obj->ex_data;
        return CKR_OK;
    }

    rc = object_ex_data_unlock(obj);
    if (rc != CKR_OK)
        return rc;

    rc = object_ex_data_lock(obj, WRITE_LOCK);
    if (rc != CKR_OK)
        return rc;

    if (obj->ex_data == NULL) {
        obj->ex_data = calloc(1, ex_data_len);
        if (obj->ex_data == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            object_ex_data_unlock(obj);
            return CKR_HOST_MEMORY;
        }

        obj->ex_data_len = ex_data_len;
        obj->ex_data_free = ex_data_free != NULL ? ex_data_free :
                                                   openssl_free_ex_data;
        obj->ex_data_reload = openssl_reload_ex_data;
    }

    *ex_data = obj->ex_data;
    return CKR_OK;
}

static CK_BBOOL openssl_need_wr_lock(OBJECT *obj, void *ex_data,
                                     size_t ex_data_len)
{
    struct openssl_ex_data *data = ex_data;

    UNUSED(obj);

    if (ex_data == NULL || ex_data_len < sizeof(struct openssl_ex_data))
        return FALSE;

    return data->pkey == NULL;
}

CK_RV openssl_specific_rsa_keygen(TEMPLATE *publ_tmpl, TEMPLATE *priv_tmpl)
{
    CK_ATTRIBUTE *publ_exp = NULL;
    CK_ATTRIBUTE *attr = NULL;
    CK_ULONG mod_bits;
    CK_BBOOL flag;
    CK_RV rc;
    CK_ULONG BNLength;
#if !OPENSSL_VERSION_PREREQ(3, 0)
    const RSA *rsa = NULL;
    const BIGNUM *bignum = NULL;
#else
    BIGNUM *bignum = NULL;
    int try;
#endif
    CK_BYTE *ssl_ptr = NULL;
    BIGNUM *e = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;

    rc = template_attribute_get_ulong(publ_tmpl, CKA_MODULUS_BITS, &mod_bits);
    if (rc != CKR_OK) {
        TRACE_ERROR("%s\n", ock_err(ERR_TEMPLATE_INCOMPLETE));
        return CKR_TEMPLATE_INCOMPLETE; // should never happen
    }

    // we don't support less than 512 bit keys in the sw
    if (mod_bits < 512 || mod_bits > OPENSSL_RSA_MAX_MODULUS_BITS) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_SIZE_RANGE));
        return CKR_KEY_SIZE_RANGE;
    }

    rc = template_attribute_get_non_empty(publ_tmpl, CKA_PUBLIC_EXPONENT,
                                          &publ_exp);
    if (rc != CKR_OK) {
        TRACE_ERROR("%s\n", ock_err(ERR_TEMPLATE_INCOMPLETE));
        return CKR_TEMPLATE_INCOMPLETE;
    }

    if (publ_exp->ulValueLen > sizeof(CK_ULONG)) {
        TRACE_ERROR("%s\n", ock_err(ERR_ATTRIBUTE_VALUE_INVALID));
        return CKR_ATTRIBUTE_VALUE_INVALID;
    }

    e = BN_new();
    if (e == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        return CKR_HOST_MEMORY;
    }
    BN_bin2bn(publ_exp->pValue, publ_exp->ulValueLen, e);

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (ctx == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }

    if (EVP_PKEY_keygen_init(ctx) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    if (mod_bits > INT_MAX
        || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, mod_bits) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
#if !OPENSSL_VERSION_PREREQ(3, 0)
    if (EVP_PKEY_CTX_set_rsa_keygen_pubexp(ctx, e) != 1) {
#else
    if (EVP_PKEY_CTX_set1_rsa_keygen_pubexp(ctx, e) != 1) {
#endif
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
#if !OPENSSL_VERSION_PREREQ(3, 0)
    e = NULL; // will be freed as part of the context
#endif
#if OPENSSL_VERSION_PREREQ(3, 0)
    /*
     * In OpenSSL 3.0 the RSA key gen algorithm has been changed and can now
     * fail to generate a key. Retry up to 10 times in such a case.
     */
    for (try = 1; try <= 10; try++) {
        if (EVP_PKEY_keygen(ctx, &pkey) == 1) {
            rc = CKR_OK;
            break;
        }

        TRACE_ERROR("%s (try %d)\n", ock_err(ERR_FUNCTION_FAILED), try);
        rc = CKR_FUNCTION_FAILED;
    }
    if (rc != CKR_OK)
        goto done;
#else
    if (EVP_PKEY_keygen(ctx, &pkey) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
#endif
#if !OPENSSL_VERSION_PREREQ(3, 0)
    if ((rsa = EVP_PKEY_get0_RSA(pkey)) == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    RSA_get0_key(rsa, &bignum, NULL, NULL);
#else
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &bignum)) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
#endif
    BNLength = BN_num_bytes(bignum);
    ssl_ptr = malloc(BNLength);
    if (ssl_ptr == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    BNLength = BN_bn2bin(bignum, ssl_ptr);
    rc = build_attribute(CKA_MODULUS, ssl_ptr, BNLength, &attr);    // in bytes
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed\n");
        goto done;
    }
    rc = template_update_attribute(publ_tmpl, attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        free(attr);
        goto done;
    }
    free(ssl_ptr);
    ssl_ptr = NULL;
#if OPENSSL_VERSION_PREREQ(3, 0)
    BN_free(bignum);
    bignum = NULL;
#endif

    // Public Exponent
#if !OPENSSL_VERSION_PREREQ(3, 0)
    RSA_get0_key(rsa, NULL, &bignum, NULL);
#else
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &bignum)) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
#endif
    BNLength = BN_num_bytes(bignum);
    ssl_ptr = malloc(BNLength);
    if (ssl_ptr == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    BNLength = BN_bn2bin(bignum, ssl_ptr);
    // in bytes
    rc = build_attribute(CKA_PUBLIC_EXPONENT, ssl_ptr, BNLength, &attr);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed\n");
        goto done;
    }
    rc = template_update_attribute(publ_tmpl, attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        free(attr);
        goto done;
    }

    /* add public exponent to the private template. Its already an attribute in
     * the private template at this point, we're just making its value correct
     */
    rc = build_attribute(CKA_PUBLIC_EXPONENT, ssl_ptr, BNLength, &attr);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed\n");
        goto done;
    }
    rc = template_update_attribute(priv_tmpl, attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        free(attr);
        goto done;
    }
    free(ssl_ptr);
    ssl_ptr = NULL;
#if OPENSSL_VERSION_PREREQ(3, 0)
    BN_free(bignum);
    bignum = NULL;
#endif

    // local = TRUE
    //
    flag = TRUE;
    rc = build_attribute(CKA_LOCAL, &flag, sizeof(CK_BBOOL), &attr);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed\n");
        goto done;
    }
    rc = template_update_attribute(publ_tmpl, attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        free(attr);
        goto done;
    }

    //
    // now, do the private key
    //
    // Cheat here and put the whole original key into the CKA_VALUE... remember
    // to force the system to not return this for RSA keys..

    // Add the modulus to the private key information
#if !OPENSSL_VERSION_PREREQ(3, 0)
    RSA_get0_key(rsa, &bignum, NULL, NULL);
#else
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &bignum)) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
#endif
    BNLength = BN_num_bytes(bignum);
    ssl_ptr = malloc(BNLength);
    if (ssl_ptr == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    BNLength = BN_bn2bin(bignum, ssl_ptr);
    rc = build_attribute(CKA_MODULUS, ssl_ptr, BNLength, &attr);    // in bytes
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed\n");
        goto done;
    }
    rc = template_update_attribute(priv_tmpl, attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        free(attr);
        goto done;
    }
    free(ssl_ptr);
    ssl_ptr = NULL;
#if OPENSSL_VERSION_PREREQ(3, 0)
    BN_free(bignum);
    bignum = NULL;
#endif

    // Private Exponent
#if !OPENSSL_VERSION_PREREQ(3, 0)
    RSA_get0_key(rsa, NULL, NULL, &bignum);
#else
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_D, &bignum)) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
#endif
    BNLength = BN_num_bytes(bignum);
    ssl_ptr = malloc(BNLength);
    if (ssl_ptr == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    BNLength = BN_bn2bin(bignum, ssl_ptr);
    rc = build_attribute(CKA_PRIVATE_EXPONENT, ssl_ptr, BNLength, &attr);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed\n");
        goto done;
    }
    rc = template_update_attribute(priv_tmpl, attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        OPENSSL_cleanse(attr, sizeof(CK_ATTRIBUTE) + attr->ulValueLen);
        free(attr);
        goto done;
    }
    OPENSSL_cleanse(ssl_ptr, BNLength);
    free(ssl_ptr);
    ssl_ptr = NULL;
#if OPENSSL_VERSION_PREREQ(3, 0)
    BN_free(bignum);
    bignum = NULL;
#endif

    // prime #1: p
#if !OPENSSL_VERSION_PREREQ(3, 0)
    RSA_get0_factors(rsa, &bignum, NULL);
#else
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_FACTOR1, &bignum)) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
#endif
    BNLength = BN_num_bytes(bignum);
    ssl_ptr = malloc(BNLength);
    if (ssl_ptr == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    BNLength = BN_bn2bin(bignum, ssl_ptr);
    rc = build_attribute(CKA_PRIME_1, ssl_ptr, BNLength, &attr);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed\n");
        goto done;
    }
    rc = template_update_attribute(priv_tmpl, attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        OPENSSL_cleanse(attr, sizeof(CK_ATTRIBUTE) + attr->ulValueLen);
        free(attr);
        goto done;
    }
    OPENSSL_cleanse(ssl_ptr, BNLength);
    free(ssl_ptr);
    ssl_ptr = NULL;
#if OPENSSL_VERSION_PREREQ(3, 0)
    BN_free(bignum);
    bignum = NULL;
#endif

    // prime #2: q
#if !OPENSSL_VERSION_PREREQ(3, 0)
    RSA_get0_factors(rsa, NULL, &bignum);
#else
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_FACTOR2, &bignum)) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
#endif
    BNLength = BN_num_bytes(bignum);
    ssl_ptr = malloc(BNLength);
    if (ssl_ptr == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    BNLength = BN_bn2bin(bignum, ssl_ptr);
    rc = build_attribute(CKA_PRIME_2, ssl_ptr, BNLength, &attr);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed\n");
        goto done;
    }
    rc = template_update_attribute(priv_tmpl, attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        OPENSSL_cleanse(attr, sizeof(CK_ATTRIBUTE) + attr->ulValueLen);
        free(attr);
        goto done;
    }
    OPENSSL_cleanse(ssl_ptr, BNLength);
    free(ssl_ptr);
    ssl_ptr = NULL;
#if OPENSSL_VERSION_PREREQ(3, 0)
    BN_free(bignum);
    bignum = NULL;
#endif

    // exponent 1: d mod(p-1)
#if !OPENSSL_VERSION_PREREQ(3, 0)
    RSA_get0_crt_params(rsa, &bignum, NULL, NULL);
#else
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_EXPONENT1, &bignum)) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
#endif
    BNLength = BN_num_bytes(bignum);
    ssl_ptr = malloc(BNLength);
    if (ssl_ptr == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    BNLength = BN_bn2bin(bignum, ssl_ptr);
    rc = build_attribute(CKA_EXPONENT_1, ssl_ptr, BNLength, &attr);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed\n");
        goto done;
    }
    rc = template_update_attribute(priv_tmpl, attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        OPENSSL_cleanse(attr, sizeof(CK_ATTRIBUTE) + attr->ulValueLen);
        free(attr);
        goto done;
    }
    OPENSSL_cleanse(ssl_ptr, BNLength);
    free(ssl_ptr);
    ssl_ptr = NULL;
#if OPENSSL_VERSION_PREREQ(3, 0)
    BN_free(bignum);
    bignum = NULL;
#endif

    // exponent 2: d mod(q-1)
#if !OPENSSL_VERSION_PREREQ(3, 0)
    RSA_get0_crt_params(rsa, NULL, &bignum, NULL);
#else
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_EXPONENT2, &bignum)) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
#endif
    BNLength = BN_num_bytes(bignum);
    ssl_ptr = malloc(BNLength);
    if (ssl_ptr == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    BNLength = BN_bn2bin(bignum, ssl_ptr);
    rc = build_attribute(CKA_EXPONENT_2, ssl_ptr, BNLength, &attr);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed\n");
        goto done;
    }
    rc = template_update_attribute(priv_tmpl, attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        OPENSSL_cleanse(attr, sizeof(CK_ATTRIBUTE) + attr->ulValueLen);
        free(attr);
        goto done;
    }
    OPENSSL_cleanse(ssl_ptr, BNLength);
    free(ssl_ptr);
    ssl_ptr = NULL;
#if OPENSSL_VERSION_PREREQ(3, 0)
    BN_free(bignum);
    bignum = NULL;
#endif

    // CRT coefficient:  q_inverse mod(p)
#if !OPENSSL_VERSION_PREREQ(3, 0)
    RSA_get0_crt_params(rsa, NULL, NULL, &bignum);
#else
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_COEFFICIENT1,
                               &bignum)) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
#endif
    BNLength = BN_num_bytes(bignum);
    ssl_ptr = malloc(BNLength);
    if (ssl_ptr == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    BNLength = BN_bn2bin(bignum, ssl_ptr);
    rc = build_attribute(CKA_COEFFICIENT, ssl_ptr, BNLength, &attr);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed\n");
        goto done;
    }
    rc = template_update_attribute(priv_tmpl, attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        OPENSSL_cleanse(attr, sizeof(CK_ATTRIBUTE) + attr->ulValueLen);
        free(attr);
        goto done;
    }
    OPENSSL_cleanse(ssl_ptr, BNLength);
    free(ssl_ptr);
    ssl_ptr = NULL;
#if OPENSSL_VERSION_PREREQ(3, 0)
    BN_free(bignum);
    bignum = NULL;
#endif

    flag = TRUE;
    rc = build_attribute(CKA_LOCAL, &flag, sizeof(CK_BBOOL), &attr);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed\n");
        goto done;
    }
    rc = template_update_attribute(priv_tmpl, attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        free(attr);
        goto done;
    }

done:
    if (ssl_ptr != NULL) {
        OPENSSL_cleanse(ssl_ptr, BNLength);
        free(ssl_ptr);
    }
    if (pkey != NULL)
        EVP_PKEY_free(pkey);
    if (ctx != NULL)
        EVP_PKEY_CTX_free(ctx);
    if (e != NULL)
        BN_free(e);
#if OPENSSL_VERSION_PREREQ(3, 0)
    if (bignum != NULL)
        BN_free(bignum);
#endif
    return rc;
}

// convert from the local PKCS11 template representation to
// the underlying requirement
// returns the pointer to the local key representation
static EVP_PKEY *rsa_convert_public_key(OBJECT *key_obj)
{
    CK_BBOOL rc;
    CK_ATTRIBUTE *modulus = NULL;
    CK_ATTRIBUTE *pub_exp = NULL;
    EVP_PKEY *pkey = NULL;
    BIGNUM *bn_mod, *bn_exp;
#if OPENSSL_VERSION_PREREQ(3, 0)
    EVP_PKEY_CTX *pctx = NULL;
    OSSL_PARAM_BLD *tmpl = NULL;
    OSSL_PARAM *params = NULL;
#else
    RSA *rsa;
#endif

    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &modulus);
    if (rc != CKR_OK)
        return NULL;
    rc = template_attribute_get_non_empty(key_obj->template,
                                          CKA_PUBLIC_EXPONENT, &pub_exp);
    if (rc != CKR_OK)
        return NULL;

    // Create and init BIGNUM structs
    bn_mod = BN_new();
    bn_exp = BN_new();

    if (bn_exp == NULL || bn_mod == NULL) {
        if (bn_mod)
            BN_free(bn_mod);
        if (bn_exp)
            BN_free(bn_exp);
        return NULL;
    }
    // Convert from strings to BIGNUMs
    BN_bin2bn((unsigned char *) modulus->pValue, modulus->ulValueLen, bn_mod);
    BN_bin2bn((unsigned char *) pub_exp->pValue, pub_exp->ulValueLen, bn_exp);

#if !OPENSSL_VERSION_PREREQ(3, 0)
    // Create an RSA key struct to return
    rsa = RSA_new();
    if (rsa == NULL) {
        if (bn_mod)
            BN_free(bn_mod);
        if (bn_exp)
            BN_free(bn_exp);
        return NULL;
    }

    RSA_set0_key(rsa, bn_mod, bn_exp, NULL);

    pkey = EVP_PKEY_new();
    if (pkey == NULL) {
       RSA_free(rsa);
       return NULL;
    }

    if (EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
        RSA_free(rsa);
        EVP_PKEY_free(pkey);
        return NULL;
    }
#else
    tmpl = OSSL_PARAM_BLD_new();
    if (tmpl == NULL)
        goto out;

    if (!OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_N, bn_mod) ||
        !OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_E, bn_exp))
        goto out;

    params = OSSL_PARAM_BLD_to_param(tmpl);
    if (params == NULL)
        goto out;

    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (pctx == NULL)
        goto out;

    if (!EVP_PKEY_fromdata_init(pctx) ||
        !EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params))
        goto out;

out:
    if (pctx != NULL)
        EVP_PKEY_CTX_free(pctx);
    if (tmpl != NULL)
        OSSL_PARAM_BLD_free(tmpl);
    if (params != NULL)
        OSSL_PARAM_free(params);
    if (bn_mod != NULL)
        BN_free(bn_mod);
    if (bn_exp != NULL)
        BN_free(bn_exp);
#endif

    return pkey;
}

static EVP_PKEY *rsa_convert_private_key(OBJECT *key_obj)
{
    CK_ATTRIBUTE *modulus = NULL;
    CK_ATTRIBUTE *pub_exp = NULL;
    CK_ATTRIBUTE *priv_exp = NULL;
    CK_ATTRIBUTE *prime1 = NULL;
    CK_ATTRIBUTE *prime2 = NULL;
    CK_ATTRIBUTE *exp_1 = NULL;
    CK_ATTRIBUTE *exp_2 = NULL;
    CK_ATTRIBUTE *coeff = NULL;
    CK_BYTE *d_buf = NULL;
    EVP_PKEY *pkey = NULL;
#if OPENSSL_VERSION_PREREQ(3, 0)
    EVP_PKEY_CTX *pctx = NULL;
    OSSL_PARAM_BLD *tmpl = NULL;
    OSSL_PARAM *params = NULL;
#else
    RSA *rsa;
#endif
    BIGNUM *bn_mod, *bn_pub_exp, *bn_priv_exp, *bn_p1, *bn_p2, *bn_e1, *bn_e2,
        *bn_cf;

    template_attribute_get_non_empty(key_obj->template, CKA_MODULUS, &modulus);
    template_attribute_get_non_empty(key_obj->template,  CKA_PUBLIC_EXPONENT,
                                     &pub_exp);
    template_attribute_find(key_obj->template, CKA_PRIVATE_EXPONENT, &priv_exp);
    template_attribute_find(key_obj->template, CKA_PRIME_1, &prime1);
    template_attribute_find(key_obj->template, CKA_PRIME_2, &prime2);
    template_attribute_find(key_obj->template, CKA_EXPONENT_1, &exp_1);
    template_attribute_find(key_obj->template, CKA_EXPONENT_2,&exp_2);
    template_attribute_find(key_obj->template, CKA_COEFFICIENT, &coeff);

    if (!prime2 && !modulus) {
        return NULL;
    }

#if !OPENSSL_VERSION_PREREQ(3, 0)
    // Create and init all the RSA and BIGNUM structs we need.
    rsa = RSA_new();
    if (rsa == NULL)
        return NULL;

    /*
     * Depending if an engine is loaded on OpenSSL and define its own
     * RSA_METHOD, we can end up having an infinite loop as the SOFT
     * Token doesn't implement RSA and, instead, calls OpenSSL for it.
     * So to avoid it we set RSA methods to the default rsa methods.
     */
    RSA_set_method(rsa, RSA_PKCS1_OpenSSL());
#endif

    bn_mod = BN_new();
    bn_pub_exp = BN_new();
    bn_priv_exp = BN_secure_new();
    bn_p1 = BN_secure_new();
    bn_p2 = BN_secure_new();
    bn_e1 = BN_secure_new();
    bn_e2 = BN_secure_new();
    bn_cf = BN_secure_new();

    if ((bn_cf == NULL) || (bn_e2 == NULL) || (bn_e1 == NULL) ||
        (bn_p2 == NULL) || (bn_p1 == NULL) || (bn_priv_exp == NULL) ||
        (bn_pub_exp == NULL) || (bn_mod == NULL))
        goto out;

    // CRT key?
    if (prime1) {
        CK_ULONG mod_len;

        if (!prime2 || !exp_1 || !exp_2 || !coeff)
            goto out;

        mod_len = modulus->ulValueLen;

        // Even though this is CRT key, OpenSSL requires the
        // modulus and exponents filled in or encrypt and decrypt will
        // not work
        BN_bin2bn((unsigned char *) modulus->pValue, modulus->ulValueLen,
                  bn_mod);
        BN_bin2bn((unsigned char *) pub_exp->pValue, pub_exp->ulValueLen,
                  bn_pub_exp);

        BN_bin2bn((unsigned char *) prime1->pValue, prime1->ulValueLen, bn_p1);
        BN_bin2bn((unsigned char *) prime2->pValue, prime2->ulValueLen, bn_p2);

        BN_bin2bn((unsigned char *) exp_1->pValue, exp_1->ulValueLen, bn_e1);
        BN_bin2bn((unsigned char *) exp_2->pValue, exp_2->ulValueLen, bn_e2);
        BN_bin2bn((unsigned char *) coeff->pValue, coeff->ulValueLen, bn_cf);

        if (priv_exp != NULL && priv_exp->ulValueLen > 0) {
            BN_bin2bn((unsigned char *) priv_exp->pValue, priv_exp->ulValueLen,
                      bn_priv_exp);
        } else {
            /*
             * CRT-only key without CKA_PRIVATE_EXPONENT. Such keys are
             * completed at object creation time via
             * openssl_specific_rsa_complete_key(), so the private exponent
             * should be available here. Calculate it transiently as a
             * fallback, in case the key object was created by an older
             * version, or by a token that does not complete RSA keys.
             */
            d_buf = OPENSSL_secure_zalloc(mod_len);
            if (d_buf == NULL)
                goto out;

            if (calc_rsa_priv_exp(key_obj->template, d_buf, mod_len)
                != CKR_OK) {
                OPENSSL_clear_free(d_buf, mod_len);
                goto out;
            }

            BN_bin2bn(d_buf, mod_len, bn_priv_exp);

            OPENSSL_clear_free(d_buf, mod_len);
            d_buf = NULL;
        }

#if !OPENSSL_VERSION_PREREQ(3, 0)
        RSA_set0_key(rsa, bn_mod, bn_pub_exp, bn_priv_exp);
        bn_mod = NULL;
        bn_pub_exp = NULL;
        bn_priv_exp = NULL;
        RSA_set0_factors(rsa, bn_p1, bn_p2);
        bn_p1 = NULL;
        bn_p2 = NULL;
        RSA_set0_crt_params(rsa, bn_e1, bn_e2, bn_cf);
        bn_e1 = NULL;
        bn_e2 = NULL;
        bn_cf = NULL;

        pkey = EVP_PKEY_new();
        if (pkey == NULL)
            goto out;

        if (EVP_PKEY_assign_RSA(pkey, rsa) != 1)
            goto out;
#else
        tmpl = OSSL_PARAM_BLD_new();
        if (tmpl == NULL)
            goto out;

        if (!OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_N, bn_mod) ||
            !OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_E, bn_pub_exp) ||
            !OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_D, bn_priv_exp) ||
            !OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_FACTOR1, bn_p1) ||
            !OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_FACTOR2, bn_p2) ||
            !OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_EXPONENT1,
                                                                       bn_e1) ||
            !OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_EXPONENT2,
                                                                       bn_e2) ||
            !OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_COEFFICIENT1,
                                                                       bn_cf))
            goto out;
#endif
    } else {                    // must be a non-CRT key
        if (!priv_exp) {
            return NULL;
        }
        BN_bin2bn((unsigned char *) modulus->pValue, modulus->ulValueLen,
                  bn_mod);
        BN_bin2bn((unsigned char *) pub_exp->pValue, pub_exp->ulValueLen,
                  bn_pub_exp);
        BN_bin2bn((unsigned char *) priv_exp->pValue, priv_exp->ulValueLen,
                  bn_priv_exp);

#if !OPENSSL_VERSION_PREREQ(3, 0)
        RSA_set0_key(rsa, bn_mod, bn_pub_exp, bn_priv_exp);
        bn_mod = NULL;
        bn_pub_exp = NULL;
        bn_priv_exp = NULL;

        pkey = EVP_PKEY_new();
        if (pkey == NULL)
            goto out;

        if (EVP_PKEY_assign_RSA(pkey, rsa) != 1)
            goto out;
#else
        tmpl = OSSL_PARAM_BLD_new();
        if (tmpl == NULL)
            goto out;

        if (!OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_N, bn_mod) ||
            !OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_E, bn_pub_exp) ||
            !OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_RSA_D, bn_priv_exp))
            goto out;
#endif
    }

#if OPENSSL_VERSION_PREREQ(3, 0)
    params = OSSL_PARAM_BLD_to_param(tmpl);
    if (params == NULL)
        goto out;

    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (pctx == NULL)
        goto out;

    if (!EVP_PKEY_fromdata_init(pctx) ||
        !EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_KEYPAIR, params))
        goto out;

    EVP_PKEY_CTX_free(pctx);
    OSSL_PARAM_BLD_free(tmpl);
    OSSL_PARAM_free(params);
    BN_free(bn_mod);
    BN_free(bn_pub_exp);
    BN_clear_free(bn_priv_exp);
    BN_clear_free(bn_p1);
    BN_clear_free(bn_p2);
    BN_clear_free(bn_e1);
    BN_clear_free(bn_e2);
    BN_clear_free(bn_cf);
#endif

    return pkey;
out:
#if !OPENSSL_VERSION_PREREQ(3, 0)
    if (rsa)
        RSA_free(rsa);
#else
    if (pctx != NULL)
        EVP_PKEY_CTX_free(pctx);
    if (tmpl != NULL)
        OSSL_PARAM_BLD_free(tmpl);
    if (params != NULL)
        OSSL_PARAM_free(params);
#endif
    if (pkey)
        EVP_PKEY_free(pkey);
    if (bn_mod)
        BN_free(bn_mod);
    if (bn_pub_exp)
        BN_free(bn_pub_exp);
    if (bn_priv_exp)
        BN_clear_free(bn_priv_exp);
    if (bn_p1)
        BN_clear_free(bn_p1);
    if (bn_p2)
        BN_clear_free(bn_p2);
    if (bn_e1)
        BN_clear_free(bn_e1);
    if (bn_e2)
        BN_clear_free(bn_e2);
    if (bn_cf)
        BN_clear_free(bn_cf);

    return NULL;
}

CK_RV openssl_specific_rsa_encrypt(STDLL_TokData_t *tokdata, CK_BYTE *in_data,
                                   CK_ULONG in_data_len, CK_BYTE *out_data,
                                   OBJECT *key_obj)
{
    struct openssl_ex_data *ex_data = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    CK_RV rc;
    size_t outlen = in_data_len;

    UNUSED(tokdata);

    rc = openssl_get_ex_data(key_obj, (void **)&ex_data,
                             sizeof(struct openssl_ex_data),
                             openssl_need_wr_lock, NULL);
    if (rc != CKR_OK)
        return rc;

    if (ex_data->pkey == NULL) {
        ex_data->pkey = rsa_convert_public_key(key_obj);
        if (ex_data->pkey == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }
    }

    pkey = ex_data->pkey;
    if (EVP_PKEY_up_ref(pkey) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (ctx == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }

    if (EVP_PKEY_encrypt_init(ctx) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    if (EVP_PKEY_encrypt(ctx, out_data, &outlen,
                         in_data, in_data_len) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    rc = CKR_OK;
done:
    if (pkey != NULL)
        EVP_PKEY_free(pkey);
    if (ctx != NULL)
        EVP_PKEY_CTX_free(ctx);
    object_ex_data_unlock(key_obj);
    return rc;
}

CK_RV openssl_specific_rsa_decrypt(STDLL_TokData_t *tokdata, CK_BYTE *in_data,
                                   CK_ULONG in_data_len, CK_BYTE *out_data,
                                   OBJECT *key_obj)
{
    struct openssl_ex_data *ex_data = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    size_t outlen = in_data_len;
    CK_RV rc;

    UNUSED(tokdata);

    rc = openssl_get_ex_data(key_obj, (void **)&ex_data,
                             sizeof(struct openssl_ex_data),
                             openssl_need_wr_lock, NULL);
    if (rc != CKR_OK)
        return rc;

    if (ex_data->pkey == NULL) {
        ex_data->pkey = rsa_convert_private_key(key_obj);
        if (ex_data->pkey == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }
    }

    pkey = ex_data->pkey;
    if (EVP_PKEY_up_ref(pkey) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (ctx == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }

    if (EVP_PKEY_decrypt_init(ctx) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    if (EVP_PKEY_decrypt(ctx, out_data, &outlen,
                         in_data, in_data_len) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    rc = CKR_OK;
done:
    if (pkey != NULL)
        EVP_PKEY_free(pkey);
    if (ctx != NULL)
        EVP_PKEY_CTX_free(ctx);
    object_ex_data_unlock(key_obj);
    return rc;
}

/*
 * Defense in depth: the RSA wrappers below use stack buffers of
 * MAX_RSA_KEYLEN bytes, so never let the modulus length exceed that.
 */
static CK_RV openssl_rsa_check_modulus_bytes(CK_ULONG modulus_bytes)
{
    if (modulus_bytes == 0 || modulus_bytes > MAX_RSA_KEYLEN) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_SIZE_RANGE));
        return CKR_KEY_SIZE_RANGE;
    }

    return CKR_OK;
}

CK_RV openssl_specific_rsa_pkcs_encrypt(STDLL_TokData_t *tokdata,
                                        CK_BYTE *in_data, CK_ULONG in_data_len,
                                        CK_BYTE *out_data,
                                        CK_ULONG *out_data_len,
                                        OBJECT *key_obj,
                                        t_rsa_encrypt rsa_encrypt_func)
{
    CK_RV rc;
    CK_ULONG modulus_bytes;
    CK_BYTE clear[MAX_RSA_KEYLEN], cipher[MAX_RSA_KEYLEN];
    CK_ATTRIBUTE *attr = NULL;

    /* format the data */
    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        return rc;
    }
    modulus_bytes = attr->ulValueLen;
    rc = openssl_rsa_check_modulus_bytes(modulus_bytes);
    if (rc != CKR_OK)
        return rc;

    rc = rsa_format_block(tokdata, in_data, in_data_len, clear,
                          modulus_bytes, PKCS_BT_2);
    if (rc != CKR_OK) {
        TRACE_DEVEL("rsa_format_block failed\n");
        goto done;
    }
    // Do an RSA public encryption
    rc = rsa_encrypt_func(tokdata, clear, modulus_bytes, cipher, key_obj);

    if (rc == CKR_OK) {
        memcpy(out_data, cipher, modulus_bytes);
        *out_data_len = modulus_bytes;
    } else {
        TRACE_DEVEL("openssl_specific_rsa_encrypt failed\n");
    }

done:
    OPENSSL_cleanse(clear, sizeof(clear));
    return rc;
}

CK_RV openssl_specific_rsa_pkcs_decrypt(STDLL_TokData_t *tokdata,
                                        CK_BYTE *in_data, CK_ULONG in_data_len,
                                        CK_BYTE *out_data,
                                        CK_ULONG *out_data_len, OBJECT *key_obj,
                                        t_rsa_decrypt rsa_decrypt_func)
{
    CK_RV rc;
    CK_BYTE out[MAX_RSA_KEYLEN];
    CK_ULONG modulus_bytes;
    unsigned char kdk[SHA256_HASH_SIZE] = { 0 };

    modulus_bytes = in_data_len;
    rc = openssl_rsa_check_modulus_bytes(modulus_bytes);
    if (rc != CKR_OK)
        return rc;

    rc = rsa_decrypt_func(tokdata, in_data, modulus_bytes, out, key_obj);
    if (rc != CKR_OK) {
        TRACE_DEVEL("openssl_specific_rsa_decrypt failed\n");
        goto done;
    }

    rc = openssl_specific_rsa_derive_kdk(tokdata, key_obj,
                                         in_data, in_data_len,
                                         kdk, sizeof(kdk));
    if (rc != CKR_OK) {
        TRACE_DEVEL("openssl_specific_rsa_derive_kdk failed\n");
        goto done;
    }

    rc = rsa_parse_block(out, modulus_bytes, out_data, out_data_len, PKCS_BT_2,
                         kdk, sizeof(kdk));

done:
    OPENSSL_cleanse(out, sizeof(out));
    return rc;
}


CK_RV openssl_specific_rsa_pkcs_sign(STDLL_TokData_t *tokdata, SESSION *sess,
                                     CK_BYTE *in_data, CK_ULONG in_data_len,
                                     CK_BYTE *signature, CK_ULONG *sig_len,
                                     OBJECT *key_obj,
                                     t_rsa_decrypt rsa_decrypt_func)
{
    CK_BYTE data[MAX_RSA_KEYLEN], sig[MAX_RSA_KEYLEN];
    CK_ULONG modulus_bytes;
    CK_RV rc;
    CK_ATTRIBUTE *attr = NULL;

    UNUSED(sess);

    /* format the data */
    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        return rc;
    }
    modulus_bytes = attr->ulValueLen;
    rc = openssl_rsa_check_modulus_bytes(modulus_bytes);
    if (rc != CKR_OK)
        return rc;

    rc = rsa_format_block(tokdata, in_data, in_data_len, data,
                          modulus_bytes, PKCS_BT_1);
    if (rc != CKR_OK) {
        TRACE_DEVEL("rsa_format_block failed\n");
        return rc;
    }

    /* signing is a private key operation --> decrypt */
    rc = rsa_decrypt_func(tokdata, data, modulus_bytes, sig, key_obj);
    if (rc == CKR_OK) {
        memcpy(signature, sig, modulus_bytes);
        *sig_len = modulus_bytes;
    } else {
        TRACE_DEVEL("openssl_specific_rsa_decrypt failed\n");
    }

    return rc;
}

CK_RV openssl_specific_rsa_pkcs_verify(STDLL_TokData_t *tokdata, SESSION *sess,
                                       CK_BYTE *in_data, CK_ULONG in_data_len,
                                       CK_BYTE *signature, CK_ULONG sig_len,
                                       OBJECT *key_obj,
                                       t_rsa_encrypt rsa_encrypt_func)
{
    CK_ATTRIBUTE *attr = NULL;
    CK_BYTE out[MAX_RSA_KEYLEN], out_data[MAX_RSA_KEYLEN];
    CK_ULONG modulus_bytes, out_data_len;
    CK_RV rc;

    UNUSED(sess);
    UNUSED(sig_len);

    out_data_len = MAX_RSA_KEYLEN;
    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        return rc;
    } else {
        modulus_bytes = attr->ulValueLen;
    }
    rc = openssl_rsa_check_modulus_bytes(modulus_bytes);
    if (rc != CKR_OK)
        return rc;

    // verifying is a public key operation --> encrypt
    //
    rc = rsa_encrypt_func(tokdata, signature, modulus_bytes, out, key_obj);
    if (rc != CKR_OK) {
        TRACE_DEVEL("openssl_specific_rsa_encrypt failed: %lx\n", rc);
        /*
         * Return CKR_SIGNATURE_INVALID in case of CKR_ARGUMENTS_BAD or
         * CKR_FUNCTION_FAILED because we dont know why the RSA op failed and
         * it may have failed due to a tampered signature being greater or equal
         * to the modulus.
         */
        if (rc == CKR_ARGUMENTS_BAD || rc == CKR_FUNCTION_FAILED) {
            TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
            rc = CKR_SIGNATURE_INVALID;
        }
        return rc;
    }

    rc = rsa_parse_block(out, modulus_bytes, out_data, &out_data_len,
                         PKCS_BT_1, NULL, 0);
    if (rc == CKR_ENCRYPTED_DATA_INVALID) {
        TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
        return CKR_SIGNATURE_INVALID;
    } else if (rc != CKR_OK) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        return CKR_FUNCTION_FAILED;
    }

    if (in_data_len != out_data_len) {
        TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
        return CKR_SIGNATURE_INVALID;
    }

    if (CRYPTO_memcmp(in_data, out_data, out_data_len) != 0) {
        TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
        return CKR_SIGNATURE_INVALID;
    }

    return rc;
}

CK_RV openssl_specific_rsa_pkcs_verify_recover(STDLL_TokData_t *tokdata,
                                               CK_BYTE *signature,
                                               CK_ULONG sig_len,
                                               CK_BYTE *out_data,
                                               CK_ULONG *out_data_len,
                                               OBJECT *key_obj,
                                               t_rsa_encrypt rsa_encrypt_func)
{
    CK_ATTRIBUTE *attr = NULL;
    CK_BYTE out[MAX_RSA_KEYLEN];
    CK_ULONG modulus_bytes;
    CK_RV rc;

    UNUSED(sig_len);

    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        return rc;
    } else {
        modulus_bytes = attr->ulValueLen;
    }
    rc = openssl_rsa_check_modulus_bytes(modulus_bytes);
    if (rc != CKR_OK)
        return rc;

    // verifying is a public key operation --> encrypt
    //
    rc = rsa_encrypt_func(tokdata, signature, modulus_bytes, out, key_obj);
    if (rc != CKR_OK) {
        TRACE_DEVEL("openssl_specific_rsa_encrypt failed: %lx\n", rc);
        /*
         * Return CKR_SIGNATURE_INVALID in case of CKR_ARGUMENTS_BAD or
         * CKR_FUNCTION_FAILED because we dont know why the RSA op failed and
         * it may have failed due to a tampered signature being greater or equal
         * to the modulus.
         */
        if (rc == CKR_ARGUMENTS_BAD || rc == CKR_FUNCTION_FAILED) {
            TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
            rc = CKR_SIGNATURE_INVALID;
        }
        return rc;
    }

    rc = rsa_parse_block(out, modulus_bytes, out_data, out_data_len, PKCS_BT_1,
                         NULL, 0);
    if (rc == CKR_ENCRYPTED_DATA_INVALID) {
        TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
        return CKR_SIGNATURE_INVALID;
    } else if (rc != CKR_OK) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
    }

    return rc;
}

CK_RV openssl_specific_rsa_pss_sign(STDLL_TokData_t *tokdata, SESSION *sess,
                                    SIGN_VERIFY_CONTEXT *ctx,
                                    CK_BYTE *in_data, CK_ULONG in_data_len,
                                    CK_BYTE *sig, CK_ULONG *sig_len,
                                    t_rsa_decrypt rsa_decrypt_func)
{
    CK_RV rc;
    CK_ULONG modbytes;
    CK_ATTRIBUTE *attr = NULL;
    OBJECT *key_obj = NULL;
    CK_BYTE *emdata = NULL;
    CK_RSA_PKCS_PSS_PARAMS *pssParms = NULL;

    UNUSED(sess);

    /* check the arguments */
    if (!in_data || !sig) {
        TRACE_ERROR("%s\n", ock_err(ERR_ARGUMENTS_BAD));
        return CKR_ARGUMENTS_BAD;
    }

    if (!ctx) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        return CKR_FUNCTION_FAILED;
    }

    pssParms = (CK_RSA_PKCS_PSS_PARAMS *) ctx->mech.pParameter;

    /* get the key */
    rc = object_mgr_find_in_map1(tokdata, ctx->key, &key_obj, READ_LOCK);
    if (rc != CKR_OK) {
        TRACE_DEVEL("object_mgr_find_in_map1 failed\n");
        return rc;
    }

    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
   if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        goto done;
    } else {
        modbytes = attr->ulValueLen;
    }

    emdata = (CK_BYTE *) malloc(modbytes);
    if (emdata == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }

    rc = emsa_pss_encode(tokdata, pssParms, in_data, in_data_len, emdata,
                         &modbytes);
    if (rc != CKR_OK)
        goto done;

    /* signing is a private key operation --> decrypt  */
    rc = rsa_decrypt_func(tokdata, emdata, modbytes, sig, key_obj);
    if (rc == CKR_OK)
        *sig_len = modbytes;
    else
        TRACE_DEVEL("openssl_specific_rsa_decrypt failed\n");

done:
    if (emdata)
        free(emdata);

    object_put(tokdata, key_obj, TRUE);
    key_obj = NULL;

    return rc;
}


CK_RV openssl_specific_rsa_pss_verify(STDLL_TokData_t *tokdata, SESSION *sess,
                                      SIGN_VERIFY_CONTEXT *ctx,
                                      CK_BYTE *in_data, CK_ULONG in_data_len,
                                      CK_BYTE *signature, CK_ULONG sig_len,
                                      t_rsa_encrypt rsa_encrypt_func)
{
    CK_RV rc;
    CK_ULONG modbytes;
    OBJECT *key_obj = NULL;
    CK_ATTRIBUTE *attr = NULL;
    CK_BYTE out[MAX_RSA_KEYLEN];
    CK_RSA_PKCS_PSS_PARAMS *pssParms = NULL;

    UNUSED(sess);

    /* check the arguments */
    if (!in_data || !signature) {
        TRACE_ERROR("%s\n", ock_err(ERR_ARGUMENTS_BAD));
        return CKR_ARGUMENTS_BAD;
    }

    if (!ctx) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        return CKR_FUNCTION_FAILED;
    }

    pssParms = (CK_RSA_PKCS_PSS_PARAMS *) ctx->mech.pParameter;

    /* get the key */
    rc = object_mgr_find_in_map1(tokdata, ctx->key, &key_obj, READ_LOCK);
    if (rc != CKR_OK) {
        TRACE_DEVEL("object_mgr_find_in_map1 failed\n");
        return rc;
    }

    rc = openssl_rsa_check_modulus_bytes(sig_len);
    if (rc != CKR_OK)
        goto done;

    /* verify is a public key operation ... encrypt */
    rc = rsa_encrypt_func(tokdata, signature, sig_len, out, key_obj);
    if (rc != CKR_OK) {
        TRACE_DEVEL("openssl_specific_rsa_encrypt failed: %lx\n", rc);
        /*
         * Return CKR_SIGNATURE_INVALID in case of CKR_ARGUMENTS_BAD or
         * CKR_FUNCTION_FAILED because we dont know why the RSA op failed and
         * it may have failed due to a tampered signature being greater or equal
         * to the modulus.
         */
        if (rc == CKR_ARGUMENTS_BAD || rc == CKR_FUNCTION_FAILED) {
            TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
            rc = CKR_SIGNATURE_INVALID;
        }
        goto done;
    }

    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        goto done;
    } else {
        modbytes = attr->ulValueLen;
    }

    /* call the pss verify scheme */
    rc = emsa_pss_verify(tokdata, pssParms, in_data, in_data_len, out,
                         modbytes);

done:
    object_put(tokdata, key_obj, TRUE);
    key_obj = NULL;

    return rc;
}


CK_RV openssl_specific_rsa_x509_encrypt(STDLL_TokData_t *tokdata,
                                        CK_BYTE *in_data, CK_ULONG in_data_len,
                                        CK_BYTE *out_data,
                                        CK_ULONG *out_data_len, OBJECT *key_obj,
                                        t_rsa_encrypt rsa_encrypt_func)
{
    CK_ATTRIBUTE *attr = NULL;
    CK_BYTE clear[MAX_RSA_KEYLEN], cipher[MAX_RSA_KEYLEN];
    CK_ULONG modulus_bytes;
    CK_RV rc;

    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        goto done;
    }

    modulus_bytes = attr->ulValueLen;
    rc = openssl_rsa_check_modulus_bytes(modulus_bytes);
    if (rc != CKR_OK)
        goto done;

    // prepad with zeros
    //
    memset(clear, 0, modulus_bytes - in_data_len);
    memcpy(&clear[modulus_bytes - in_data_len], in_data, in_data_len);

    rc = rsa_encrypt_func(tokdata, clear, modulus_bytes, cipher, key_obj);
    if (rc == CKR_OK) {
        memcpy(out_data, cipher, modulus_bytes);
        *out_data_len = modulus_bytes;
    } else {
        TRACE_DEVEL("openssl_specific_rsa_encrypt failed\n");
    }

done:
    OPENSSL_cleanse(clear, sizeof(clear));
    return rc;
}

CK_RV openssl_specific_rsa_x509_decrypt(STDLL_TokData_t *tokdata,
                                        CK_BYTE *in_data, CK_ULONG in_data_len,
                                        CK_BYTE *out_data,
                                        CK_ULONG *out_data_len, OBJECT *key_obj,
                                        t_rsa_decrypt rsa_decrypt_func)
{
    CK_ATTRIBUTE *attr = NULL;
    CK_BYTE out[MAX_RSA_KEYLEN];
    CK_ULONG modulus_bytes;
    CK_RV rc;

    UNUSED(in_data_len);

    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        goto done;
    }

    modulus_bytes = attr->ulValueLen;
    rc = openssl_rsa_check_modulus_bytes(modulus_bytes);
    if (rc != CKR_OK)
        goto done;

    rc = rsa_decrypt_func(tokdata, in_data, modulus_bytes, out, key_obj);
    if (rc == CKR_OK) {
        memcpy(out_data, out, modulus_bytes);
        *out_data_len = modulus_bytes;
    } else {
        TRACE_DEVEL("openssl_specific_rsa_decrypt failed\n");
    }

done:
    OPENSSL_cleanse(out, sizeof(out));
    return rc;
}


CK_RV openssl_specific_rsa_x509_sign(STDLL_TokData_t *tokdata, CK_BYTE *in_data,
                                     CK_ULONG in_data_len, CK_BYTE *signature,
                                     CK_ULONG *sig_len, OBJECT *key_obj,
                                     t_rsa_decrypt rsa_decrypt_func)
{
    CK_ATTRIBUTE *attr = NULL;
    CK_BYTE data[MAX_RSA_KEYLEN], sig[MAX_RSA_KEYLEN];
    CK_ULONG modulus_bytes;
    CK_RV rc;

    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        return rc;
    } else {
        modulus_bytes = attr->ulValueLen;
    }
    rc = openssl_rsa_check_modulus_bytes(modulus_bytes);
    if (rc != CKR_OK)
        return rc;

    // prepad with zeros
    //

    memset(data, 0x0, modulus_bytes - in_data_len);
    memcpy(&data[modulus_bytes - in_data_len], in_data, in_data_len);

    rc = rsa_decrypt_func(tokdata, data, modulus_bytes, sig, key_obj);
    if (rc == CKR_OK) {
        memcpy(signature, sig, modulus_bytes);
        *sig_len = modulus_bytes;
    } else {
        TRACE_DEVEL("openssl_specific_rsa_encrypt failed: %lx\n", rc);
        /*
         * Return CKR_SIGNATURE_INVALID in case of CKR_ARGUMENTS_BAD or
         * CKR_FUNCTION_FAILED because we dont know why the RSA op failed and
         * it may have failed due to a tampered signature being greater or equal
         * to the modulus.
         */
        if (rc == CKR_ARGUMENTS_BAD || rc == CKR_FUNCTION_FAILED) {
            TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
            rc = CKR_SIGNATURE_INVALID;
        }
    }

    return rc;
}

CK_RV openssl_specific_rsa_x509_verify(STDLL_TokData_t *tokdata,
                                       CK_BYTE *in_data, CK_ULONG in_data_len,
                                       CK_BYTE *signature, CK_ULONG sig_len,
                                       OBJECT *key_obj,
                                       t_rsa_encrypt rsa_encrypt_func)
{
    CK_ATTRIBUTE *attr = NULL;
    CK_BYTE out[MAX_RSA_KEYLEN];
    CK_ULONG modulus_bytes;
    CK_RV rc;

    UNUSED(sig_len);

    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        return rc;
    } else {
        modulus_bytes = attr->ulValueLen;
    }
    rc = openssl_rsa_check_modulus_bytes(modulus_bytes);
    if (rc != CKR_OK)
        return rc;

    rc = rsa_encrypt_func(tokdata, signature, modulus_bytes, out, key_obj);
    if (rc == CKR_OK) {
        CK_ULONG pos1, pos2, len;
        // it should be noted that in_data_len is not necessarily
        // the same as the modulus length
        //
        for (pos1 = 0; pos1 < in_data_len; pos1++)
            if (in_data[pos1] != 0)
                break;

        for (pos2 = 0; pos2 < modulus_bytes; pos2++)
            if (out[pos2] != 0)
                break;

        // at this point, pos1 and pos2 point to the first non-zero
        // bytes in the input data and the decrypted signature
        // (the recovered data), respectively.
        if ((in_data_len - pos1) != (modulus_bytes - pos2)) {
            TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
            return CKR_SIGNATURE_INVALID;
        }
        len = in_data_len - pos1;

        if (CRYPTO_memcmp(&in_data[pos1], &out[pos2], len) != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
            return CKR_SIGNATURE_INVALID;
        }
        return CKR_OK;
    } else {
        TRACE_DEVEL("openssl_specific_rsa_encrypt failed: %lx\n", rc);
        /*
         * Return CKR_SIGNATURE_INVALID in case of CKR_ARGUMENTS_BAD or
         * CKR_FUNCTION_FAILED because we dont know why the RSA op failed and
         * it may have failed due to a tampered signature being greater or equal
         * to the modulus.
         */
        if (rc == CKR_ARGUMENTS_BAD || rc == CKR_FUNCTION_FAILED) {
            TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
            rc = CKR_SIGNATURE_INVALID;
        }
    }

    return rc;
}

CK_RV openssl_specific_rsa_x509_verify_recover(STDLL_TokData_t *tokdata,
                                               CK_BYTE *signature,
                                               CK_ULONG sig_len,
                                               CK_BYTE *out_data,
                                               CK_ULONG *out_data_len,
                                               OBJECT *key_obj,
                                               t_rsa_encrypt rsa_encrypt_func)
{
    CK_ATTRIBUTE *attr = NULL;
    CK_BYTE out[MAX_RSA_KEYLEN];
    CK_ULONG modulus_bytes;
    CK_RV rc;

    UNUSED(sig_len);

    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        return rc;
    } else {
        modulus_bytes = attr->ulValueLen;
    }
    rc = openssl_rsa_check_modulus_bytes(modulus_bytes);
    if (rc != CKR_OK)
        return rc;

    rc = rsa_encrypt_func(tokdata, signature, modulus_bytes, out, key_obj);
    if (rc == CKR_OK) {
        memcpy(out_data, out, modulus_bytes);
        *out_data_len = modulus_bytes;
    } else {
        TRACE_DEVEL("openssl_specific_rsa_encrypt failed\n");
    }

    return rc;
}

CK_RV openssl_specific_rsa_oaep_encrypt(STDLL_TokData_t *tokdata,
                                        ENCR_DECR_CONTEXT *ctx,
                                        CK_BYTE *in_data, CK_ULONG in_data_len,
                                        CK_BYTE *out_data,
                                        CK_ULONG *out_data_len, CK_BYTE *hash,
                                        CK_ULONG hlen,
                                        t_rsa_encrypt rsa_encrypt_func)
{
    CK_RV rc;
    CK_BYTE cipher[MAX_RSA_KEYLEN];
    CK_ULONG modulus_bytes;
    CK_ATTRIBUTE *attr = NULL;
    CK_BYTE *em_data = NULL;
    OBJECT *key_obj = NULL;
    CK_RSA_PKCS_OAEP_PARAMS_PTR oaepParms = NULL;

    if (!in_data || !out_data || !hash) {
        TRACE_ERROR("%s\n", ock_err(ERR_ARGUMENTS_BAD));
        return CKR_ARGUMENTS_BAD;
    }

    oaepParms = (CK_RSA_PKCS_OAEP_PARAMS_PTR) ctx->mech.pParameter;

    rc = object_mgr_find_in_map1(tokdata, ctx->key, &key_obj, READ_LOCK);
    if (rc != CKR_OK) {
        TRACE_DEVEL("object_mgr_find_in_map1 failed\n");
        return rc;
    }

    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        goto done;
    }

    modulus_bytes = attr->ulValueLen;
    rc = openssl_rsa_check_modulus_bytes(modulus_bytes);
    if (rc != CKR_OK)
        goto done;

    /* pkcs1v2.2, section 7.1.1 Step 2:
     * EME-OAEP encoding.
     */
    em_data = (CK_BYTE *) malloc(modulus_bytes * sizeof(CK_BYTE));
    if (em_data == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }

    rc = encode_eme_oaep(tokdata, in_data, in_data_len, em_data,
                         modulus_bytes, oaepParms->mgf, hash, hlen);
    if (rc != CKR_OK)
        goto done;

    rc = rsa_encrypt_func(tokdata, em_data, modulus_bytes, cipher, key_obj);
    if (rc == CKR_OK) {
        memcpy(out_data, cipher, modulus_bytes);
        *out_data_len = modulus_bytes;
    } else {
        TRACE_DEVEL("openssl_specific_rsa_encrypt failed\n");
    }

done:
    if (em_data) {
        OPENSSL_cleanse(em_data, modulus_bytes * sizeof(CK_BYTE));
        free(em_data);
    }

    object_put(tokdata, key_obj, TRUE);
    key_obj = NULL;

    return rc;
}

CK_RV openssl_specific_rsa_oaep_decrypt(STDLL_TokData_t *tokdata,
                                        ENCR_DECR_CONTEXT *ctx,
                                        CK_BYTE *in_data, CK_ULONG in_data_len,
                                        CK_BYTE *out_data,
                                        CK_ULONG *out_data_len, CK_BYTE *hash,
                                        CK_ULONG hlen,
                                        t_rsa_encrypt rsa_decrypt_func)
{
    CK_RV rc;
    CK_BYTE *decr_data = NULL;
    OBJECT *key_obj = NULL;
    CK_ATTRIBUTE *attr = NULL;
    CK_RSA_PKCS_OAEP_PARAMS_PTR oaepParms = NULL;

    if (!in_data || !out_data || !hash) {
        TRACE_ERROR("%s\n", ock_err(ERR_ARGUMENTS_BAD));
        return CKR_ARGUMENTS_BAD;
    }

    oaepParms = (CK_RSA_PKCS_OAEP_PARAMS_PTR) ctx->mech.pParameter;

    rc = object_mgr_find_in_map1(tokdata, ctx->key, &key_obj, READ_LOCK);
    if (rc != CKR_OK) {
        TRACE_DEVEL("object_mgr_find_in_map1 failed\n");
        return rc;
    }

    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        goto error;
    }

    *out_data_len = attr->ulValueLen;

    decr_data = (CK_BYTE *) malloc(in_data_len);
    if (decr_data == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto error;
    }

    rc = rsa_decrypt_func(tokdata, in_data, in_data_len, decr_data, key_obj);
    if (rc != CKR_OK)
        goto error;

    /* pkcs1v2.2, section 7.1.2 Step 2:
     * EME-OAEP decoding.
     */
    rc = decode_eme_oaep(tokdata, decr_data, in_data_len, out_data,
                         out_data_len, oaepParms->mgf, hash, hlen);

error:
    if (decr_data) {
        OPENSSL_cleanse(decr_data, in_data_len);
        free(decr_data);
    }

    object_put(tokdata, key_obj, TRUE);
    key_obj = NULL;

    return rc;
}


#ifndef NO_EC

static int curve_nid_from_params(const CK_BYTE *params, CK_ULONG params_len)
{
    const unsigned char *oid;
    ASN1_OBJECT *obj = NULL;
    EC_GROUP *grp;
    int nid;

    oid = params;
    obj = d2i_ASN1_OBJECT(NULL, &oid, params_len);
    if (obj == NULL || oid != params + params_len) {
        TRACE_ERROR("curve not supported by OpenSSL.\n");
        return NID_undef;
    }

    nid = OBJ_obj2nid(obj);
    ASN1_OBJECT_free(obj);

#if OPENSSL_VERSION_PREREQ(3, 0)
    switch (nid) {
    case NID_ED25519:
    case NID_X25519:
    case NID_ED448:
    case NID_X448:
        return nid;
    }
#endif

    grp = EC_GROUP_new_by_curve_name(nid);
    if (grp == NULL) {
        TRACE_ERROR("curve not supported by OpenSSL.\n");
        return NID_undef;
    }

    EC_GROUP_free(grp);

    return nid;
}

static int ec_prime_len_from_nid(int nid)
{
    EC_GROUP *group;
    int primelen;

#if OPENSSL_VERSION_PREREQ(3, 0)
    switch (nid) {
    case NID_ED25519:
    case NID_X25519:
        return (CURVE256 + 7) / 8;
    case NID_ED448:
    case NID_X448:
        return (CURVE448 + 7) / 8;
    }
#endif

    group = EC_GROUP_new_by_curve_name(nid);
    if (group == NULL)
        return -1;

    primelen = EC_GROUP_order_bits(group);

    EC_GROUP_free(group);

    return (primelen + 7) / 8;
}

static int ec_prime_len_from_pkey(EVP_PKEY *pkey)
{
#if !OPENSSL_VERSION_PREREQ(3, 0)
    return (EC_GROUP_order_bits(EC_KEY_get0_group(
                             EVP_PKEY_get0_EC_KEY(pkey))) + 7) / 8;
#else
    size_t curve_len;
    char curve[80];

    if (!EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME,
                                        curve, sizeof(curve), &curve_len))
        return -1;

    return ec_prime_len_from_nid(OBJ_sn2nid(curve));
#endif
}


#if !OPENSSL_VERSION_PREREQ(3, 0)
static CK_RV make_ec_key_from_params(const CK_BYTE *params, CK_ULONG params_len,
                                     EC_KEY **key)
{
    EC_KEY *ec_key = NULL;
    int nid;
    CK_RV rc = CKR_OK;

    nid = curve_nid_from_params(params, params_len);
    if (nid == NID_undef) {
        TRACE_ERROR("curve not supported by OpenSSL.\n");
        rc = CKR_CURVE_NOT_SUPPORTED;
        goto out;
    }

    ec_key = EC_KEY_new_by_curve_name(nid);
    if (ec_key == NULL) {
       TRACE_ERROR("curve not supported by OpenSSL.\n");
       rc = CKR_CURVE_NOT_SUPPORTED;
       goto out;
    }

out:
    if (rc != CKR_OK) {
        if (ec_key != NULL)
            EC_KEY_free(ec_key);

        return rc;
    }

    *key = ec_key;

    return CKR_OK;
}
#endif

#if OPENSSL_VERSION_PREREQ(3, 0)
static CK_RV build_pkey_from_params(OSSL_PARAM_BLD *tmpl, int pkey_type,
                                    int selection, EVP_PKEY **pkey)
{

    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    CK_RV rc = CKR_OK;

    params = OSSL_PARAM_BLD_to_param(tmpl);
    if (params == NULL) {
        TRACE_ERROR("OSSL_PARAM_BLD_to_param failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    pctx = EVP_PKEY_CTX_new_id(pkey_type, NULL);
    if (pctx == NULL) {
        TRACE_ERROR("EVP_PKEY_CTX_new_id failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (!EVP_PKEY_fromdata_init(pctx) ||
        !EVP_PKEY_fromdata(pctx, pkey, selection, params)) {
        TRACE_ERROR("EVP_PKEY_fromdata failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    EVP_PKEY_CTX_free(pctx);
    pctx = EVP_PKEY_CTX_new(*pkey, NULL);
    if (pctx == NULL) {
        TRACE_ERROR("EVP_PKEY_CTX_new failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        if (EVP_PKEY_check(pctx) != 1) {
            TRACE_ERROR("EVP_PKEY_check failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
    } else {
        if (EVP_PKEY_public_check(pctx) != 1) {
            TRACE_ERROR("EVP_PKEY_public_check failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
    }

out:
    if (pctx != NULL)
        EVP_PKEY_CTX_free(pctx);
    if (params != NULL)
        OSSL_PARAM_free(params);

    if (rc != 0 && *pkey != NULL) {
        EVP_PKEY_free(*pkey);
        *pkey = NULL;
    }

    return rc;
}
#endif

#if !OPENSSL_VERSION_PREREQ(3, 0)
static CK_RV fill_ec_key_from_pubkey(EC_KEY *ec_key, const CK_BYTE *data,
                                     CK_ULONG data_len, CK_BBOOL allow_raw,
                                     int nid, EVP_PKEY **ec_pkey)
#else
static CK_RV fill_ec_key_from_pubkey(OSSL_PARAM_BLD *tmpl, const CK_BYTE *data,
                                     CK_ULONG data_len, CK_BBOOL allow_raw,
                                     int nid, EVP_PKEY **ec_pkey)
#endif
{
    CK_BYTE *ecpoint = NULL;
    CK_ULONG ecpoint_len, privlen;
    CK_BBOOL allocated = FALSE;
    int len;
#if OPENSSL_VERSION_PREREQ(3, 0)
    int pkey_type;
#endif
    CK_RV rc;

    switch (nid) {
#if OPENSSL_VERSION_PREREQ(3, 0)
    case NID_ED25519:
    case NID_ED448:
    case NID_X25519:
    case NID_X448:
        /* Edwards/Montgomery is always raw  */
        ecpoint = (CK_BYTE *)data;
        ecpoint_len = data_len;

        pkey_type = nid;
        break;
#endif
    default:
        len = ec_prime_len_from_nid(nid);
        if (len <= 0) {
            TRACE_ERROR("ec_prime_len_from_nid failed\n");
            rc = CKR_CURVE_NOT_SUPPORTED;
            goto out;
        }
        privlen = len;

        rc = ec_point_from_public_data(data, data_len, privlen, allow_raw,
                                       &allocated, &ecpoint, &ecpoint_len);
        if (rc != CKR_OK) {
            TRACE_DEVEL("ec_point_from_public_data failed\n");
            goto out;
        }

#if OPENSSL_VERSION_PREREQ(3, 0)
        pkey_type = EVP_PKEY_EC;
#endif
        break;
    }

#if !OPENSSL_VERSION_PREREQ(3, 0)
    if (!EC_KEY_oct2key(ec_key, ecpoint, ecpoint_len, NULL)) {
        TRACE_ERROR("EC_KEY_oct2key failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (!EC_KEY_check_key(ec_key)) {
        TRACE_ERROR("EC_KEY_check_key failed\n");
        rc = CKR_PUBLIC_KEY_INVALID;
        goto out;
    }

    *ec_pkey = EVP_PKEY_new();
    if (*ec_pkey == NULL) {
       TRACE_ERROR("EVP_PKEY_CTX_new failed.\n");
       rc = CKR_HOST_MEMORY;
       goto out;
    }

    if (!EVP_PKEY_assign_EC_KEY(*ec_pkey, ec_key)) {
        TRACE_ERROR("EVP_PKEY_assign_EC_KEY failed.\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }
#else
    if (!OSSL_PARAM_BLD_push_octet_string(tmpl,
                                          OSSL_PKEY_PARAM_PUB_KEY,
                                          ecpoint, ecpoint_len)) {
        TRACE_ERROR("OSSL_PARAM_BLD_push_octet_string failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    rc = build_pkey_from_params(tmpl, pkey_type, EVP_PKEY_PUBLIC_KEY, ec_pkey);
    if (rc != CKR_OK) {
        TRACE_ERROR("build_pkey_from_params failed\n");
        goto out;
    }
 #endif

out:
    if (allocated && ecpoint != NULL)
        free(ecpoint);

    return rc;
}

#if !OPENSSL_VERSION_PREREQ(3, 0)
static CK_RV fill_ec_key_from_privkey(EC_KEY *ec_key, const CK_BYTE *data,
                                      CK_ULONG data_len, EVP_PKEY **ec_pkey)
#else
static CK_RV fill_ec_key_from_privkey(OSSL_PARAM_BLD *tmpl, const CK_BYTE *data,
                                      CK_ULONG data_len, int nid,
                                      EVP_PKEY **ec_pkey)
#endif
{
    EC_POINT *point = NULL;
#if OPENSSL_VERSION_PREREQ(3, 0)
    EC_GROUP *group = NULL;
    BIGNUM *bn_priv = NULL;
    unsigned char *pub_key = NULL;
    unsigned int pub_key_len;
    point_conversion_form_t form;
    int pkey_type;
#endif
    CK_RV rc = CKR_OK;

#if !OPENSSL_VERSION_PREREQ(3, 0)
    if (!EC_KEY_oct2priv(ec_key, data, data_len)) {
        TRACE_ERROR("EC_KEY_oct2priv failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    point = EC_POINT_new(EC_KEY_get0_group(ec_key));
    if (point == NULL) {
        TRACE_ERROR("EC_POINT_new failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (!EC_POINT_mul(EC_KEY_get0_group(ec_key), point,
                      EC_KEY_get0_private_key(ec_key), NULL, NULL, NULL)) {
        TRACE_ERROR("EC_POINT_mul failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (!EC_KEY_set_public_key(ec_key, point)) {
        TRACE_ERROR("EC_KEY_set_public_key failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (!EC_KEY_check_key(ec_key)) {
        TRACE_ERROR("EC_KEY_check_key failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    *ec_pkey = EVP_PKEY_new();
    if (*ec_pkey == NULL) {
       TRACE_ERROR("EVP_PKEY_CTX_new failed.\n");
       rc = CKR_HOST_MEMORY;
       goto out;
    }

    if (!EVP_PKEY_assign_EC_KEY(*ec_pkey, ec_key)) {
        TRACE_ERROR("EVP_PKEY_assign_EC_KEY failed.\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }
#else
    switch (nid) {
    case NID_ED25519:
    case NID_ED448:
    case NID_X25519:
    case NID_X448:
        /* Edwards/Montgomery: private key is a octet string */
        if (!OSSL_PARAM_BLD_push_octet_string(tmpl, OSSL_PKEY_PARAM_PRIV_KEY,
                                              data, data_len)) {
            TRACE_ERROR("OSSL_PARAM_BLD_push_octet_string failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        pkey_type = nid;
        break;
    default:
        /* EC: private key is a bignum */
        group = EC_GROUP_new_by_curve_name(nid);
        if (group == NULL) {
            TRACE_ERROR("EC_GROUP_new_by_curve_name failed\n");
            rc = CKR_CURVE_NOT_SUPPORTED;
            goto out;
        }

        point = EC_POINT_new(group);
        if (point == NULL) {
            TRACE_ERROR("EC_POINT_new failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        bn_priv = BN_secure_new();
        if (bn_priv == NULL) {
            TRACE_ERROR("BN_secure_new failed\n");
            rc = CKR_HOST_MEMORY;
            goto out;
        }

        if (BN_bin2bn(data, data_len, bn_priv) == NULL) {
            TRACE_ERROR("BN_bin2bn failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        if (!EC_POINT_mul(group, point, bn_priv, NULL, NULL, NULL)) {
            TRACE_ERROR("EC_POINT_mul failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        form = EC_GROUP_get_point_conversion_form(group);
        pub_key_len = EC_POINT_point2buf(group, point, form, &pub_key,
                                         NULL);
        if (pub_key_len == 0) {
            TRACE_ERROR("EC_POINT_point2buf failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        if (!OSSL_PARAM_BLD_push_octet_string(tmpl, OSSL_PKEY_PARAM_PUB_KEY,
                                              pub_key, pub_key_len)) {
            TRACE_ERROR("OSSL_PARAM_BLD_push_octet_string failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        if (!OSSL_PARAM_BLD_push_BN(tmpl, OSSL_PKEY_PARAM_PRIV_KEY, bn_priv)) {
            TRACE_ERROR("OSSL_PARAM_BLD_push_BN failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        pkey_type = EVP_PKEY_EC;
        break;
    }

    rc = build_pkey_from_params(tmpl, pkey_type, EVP_PKEY_KEYPAIR, ec_pkey);
    if (rc != CKR_OK) {
        TRACE_ERROR("build_pkey_from_params failed\n");
        goto out;
    }
#endif

out:
    if (point != NULL)
        EC_POINT_free(point);
#if OPENSSL_VERSION_PREREQ(3, 0)
    if (group != NULL)
        EC_GROUP_free(group);
    if (bn_priv != NULL)
        BN_clear_free(bn_priv);
    if (pub_key != NULL)
        OPENSSL_free(pub_key);
#endif

    return rc;
}

CK_RV openssl_make_ec_key_from_template(TEMPLATE *template, EVP_PKEY **pkey)
{
    CK_ATTRIBUTE *attr = NULL;
    CK_OBJECT_CLASS keyclass;
    CK_KEY_TYPE keytype;
    EVP_PKEY *ec_pkey = NULL;
    int nid;
#if !OPENSSL_VERSION_PREREQ(3, 0)
    EC_KEY *ec_key = NULL;
#else
    OSSL_PARAM_BLD *tmpl = NULL;
#endif
    CK_RV rc;

    rc = template_attribute_get_ulong(template, CKA_CLASS, &keyclass);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_CLASS in the template\n");
        goto out;
    }

    rc = template_attribute_get_ulong(template, CKA_KEY_TYPE, &keytype);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_CLASS in the template\n");
        goto out;
    }

    rc = template_attribute_get_non_empty(template, CKA_EC_PARAMS, &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_EC_PARAMS in the template\n");
        goto out;
    }

    nid = curve_nid_from_params(attr->pValue, attr->ulValueLen);
    if (nid == NID_undef) {
        TRACE_ERROR("curve not supported by OpenSSL.\n");
        rc = CKR_CURVE_NOT_SUPPORTED;
        goto out;
    }

    switch (nid) {
    case NID_ED25519:
    case NID_ED448:
        if (keytype != CKK_EC_EDWARDS) {
            TRACE_ERROR("Edwards curve only supported with CKK_EC_EDWARDS "
                        "key type.\n");
            rc = CKR_CURVE_NOT_SUPPORTED;
            goto out;
        }
        break;
    case NID_X25519:
    case NID_X448:
        if (keytype != CKK_EC_MONTGOMERY) {
            TRACE_ERROR("Montgomery curve only supported with "
                        "CKK_EC_MONTGOMERY key type.\n");
            rc = CKR_CURVE_NOT_SUPPORTED;
            goto out;
        }
        break;
    default:
        if (keytype != CKK_EC) {
            TRACE_ERROR("EC curve only supported with CKK_EC key type.\n");
            rc = CKR_CURVE_NOT_SUPPORTED;
            goto out;
        }
        break;
    }

#if !OPENSSL_VERSION_PREREQ(3, 0)
    rc = make_ec_key_from_params(attr->pValue, attr->ulValueLen, &ec_key);
    if (rc != CKR_OK)
        goto out;
#else
    tmpl = OSSL_PARAM_BLD_new();
    if (tmpl == NULL) {
        TRACE_ERROR("OSSL_PARAM_BLD_new failed\n");
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    if (!OSSL_PARAM_BLD_push_utf8_string(tmpl, OSSL_PKEY_PARAM_GROUP_NAME,
                                         OBJ_nid2sn(nid), 0)) {
        TRACE_ERROR("OSSL_PARAM_BLD_push_utf8_string failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }
#endif

    switch (keyclass) {
    case CKO_PUBLIC_KEY:
        rc = template_attribute_get_non_empty(template, CKA_EC_POINT, &attr);
        if (rc != CKR_OK) {
            TRACE_ERROR("Could not find CKA_EC_POINT in the template\n");
            goto out;
        }

#if !OPENSSL_VERSION_PREREQ(3, 0)
        rc = fill_ec_key_from_pubkey(ec_key, attr->pValue, attr->ulValueLen,
                                     FALSE, nid, &ec_pkey);
#else
        rc = fill_ec_key_from_pubkey(tmpl, attr->pValue, attr->ulValueLen,
                                     FALSE, nid, &ec_pkey);
#endif
        if (rc != CKR_OK) {
            TRACE_DEVEL("fill_ec_key_from_pubkey failed\n");
            goto out;
        }
        break;

    case CKO_PRIVATE_KEY:
        rc = template_attribute_get_non_empty(template, CKA_VALUE, &attr);
        if (rc != CKR_OK) {
            TRACE_ERROR("Could not find CKA_VALUE in the template\n");
            goto out;
        }

#if !OPENSSL_VERSION_PREREQ(3, 0)
        rc = fill_ec_key_from_privkey(ec_key, attr->pValue, attr->ulValueLen,
                                      &ec_pkey);
#else
        rc = fill_ec_key_from_privkey(tmpl, attr->pValue, attr->ulValueLen,
                                      nid, &ec_pkey);

#endif
        if (rc != CKR_OK) {
            TRACE_DEVEL("fill_ec_key_from_privkey failed\n");
            goto out;
        }
        break;

    default:
        rc = CKR_KEY_FUNCTION_NOT_PERMITTED;
        goto out;
    }

#if !OPENSSL_VERSION_PREREQ(3, 0)
    ec_key = NULL;
#endif

    rc = CKR_OK;

out:
#if OPENSSL_VERSION_PREREQ(3, 0)
    if (tmpl != NULL)
        OSSL_PARAM_BLD_free(tmpl);
#endif

    if (rc != CKR_OK) {
        if (ec_pkey != NULL)
            EVP_PKEY_free(ec_pkey);
#if !OPENSSL_VERSION_PREREQ(3, 0)
        if (ec_key != NULL)
            EC_KEY_free(ec_key);
#endif

        return rc;
    }

    *pkey = ec_pkey;

    return CKR_OK;
}

#if OPENSSL_VERSION_PREREQ(3, 0)
/*
 * Calculate the EC-Edwards public key (ECPoint) from the EC-Edwards private key.
 */
CK_RV openssl_ec_edwards_point_from_priv_key(CK_BYTE *parms, CK_ULONG parms_len,
                                             CK_BYTE *priv, CK_ULONG priv_len,
                                             CK_BYTE **point,
                                             CK_ULONG *point_len)
{
    OSSL_PARAM_BLD *tmpl = NULL;
    EVP_PKEY *ed_pkey = NULL;
    CK_RV rc;
    size_t pub_len = 0;
    CK_BYTE *pub = NULL;
    int nid;

    nid = curve_nid_from_params(parms, parms_len);
    if (nid == NID_undef) {
        TRACE_ERROR("curve not supported by OpenSSL.\n");
        rc = CKR_CURVE_NOT_SUPPORTED;
        goto out;
    }

    tmpl = OSSL_PARAM_BLD_new();
    if (tmpl == NULL) {
        TRACE_ERROR("OSSL_PARAM_BLD_new failed\n");
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    if (!OSSL_PARAM_BLD_push_utf8_string(tmpl, OSSL_PKEY_PARAM_GROUP_NAME,
                                         OBJ_nid2sn(nid), 0)) {
        TRACE_ERROR("OSSL_PARAM_BLD_push_utf8_string failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    rc = fill_ec_key_from_privkey(tmpl, priv, priv_len, nid, &ed_pkey);
     if (rc != CKR_OK) {
         TRACE_DEVEL("fill_ec_key_from_privkey failed\n");
         goto out;
     }

     if (EVP_PKEY_get_octet_string_param(ed_pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                         NULL, 0, &pub_len) != 1) {
         TRACE_DEVEL("EVP_PKEY_get_octet_string_param failed\n");
         rc = CKR_FUNCTION_FAILED;
         goto out;
     }

     pub = malloc(pub_len);
     if (pub == NULL) {
         rc = CKR_HOST_MEMORY;
         goto out;
     }

     if (EVP_PKEY_get_octet_string_param(ed_pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                         pub, pub_len, &pub_len) != 1) {
         TRACE_DEVEL("EVP_PKEY_get_octet_string_param failed\n");
         rc = CKR_FUNCTION_FAILED;
         goto out;
     }

     *point = pub;
     *point_len = pub_len;
     pub = NULL;

out:
    if (tmpl != NULL)
        OSSL_PARAM_BLD_free(tmpl);

    if (ed_pkey != NULL)
        EVP_PKEY_free(ed_pkey);

    if (pub != NULL)
        free(pub);

    return rc;
}
#endif

CK_RV openssl_specific_ec_generate_keypair(STDLL_TokData_t *tokdata,
                                           TEMPLATE *publ_tmpl,
                                           TEMPLATE *priv_tmpl,
                                           CK_MECHANISM_TYPE mech)
{

    CK_ATTRIBUTE *attr = NULL, *ec_point_attr, *value_attr, *parms_attr;
#if !OPENSSL_VERSION_PREREQ(3, 0)
    const EC_KEY *ec_key = NULL;
    BN_CTX *bnctx = NULL;
#else
    BIGNUM *bn_d = NULL;
    int len;
    size_t d_size;
#endif
    CK_BYTE *ecpoint = NULL, *enc_ecpoint = NULL, *d = NULL;
    CK_ULONG enc_ecpoint_len, d_len;
    size_t ecpoint_len;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *ec_pkey = NULL;
    int nid, pkey_type;
    CK_RV rc;

    UNUSED(tokdata);

    rc = template_attribute_get_non_empty(publ_tmpl, CKA_EC_PARAMS, &attr);
    if (rc != CKR_OK)
        goto out;

    nid = curve_nid_from_params(attr->pValue, attr->ulValueLen);
    if (nid == NID_undef) {
        TRACE_ERROR("curve not supported by OpenSSL.\n");
        rc = CKR_CURVE_NOT_SUPPORTED;
        goto out;
    }

    switch (nid) {
#if OPENSSL_VERSION_PREREQ(3, 0)
    case NID_ED25519:
    case NID_ED448:
        if (mech != CKM_EC_EDWARDS_KEY_PAIR_GEN) {
            TRACE_ERROR("Edwards curve only supported with "
                        "CKM_EC_EDWARDS_KEY_PAIR_GEN.\n");
            rc = CKR_CURVE_NOT_SUPPORTED;
            goto out;
        }
        pkey_type = nid;
        break;
    case NID_X25519:
    case NID_X448:
        if (mech != CKM_EC_MONTGOMERY_KEY_PAIR_GEN) {
            TRACE_ERROR("Montgomery curve only supported with "
                        "CKM_EC_MONTGOMERY_KEY_PAIR_GEN.\n");
            rc = CKR_CURVE_NOT_SUPPORTED;
            goto out;
        }
        pkey_type = nid;
        break;
#endif
    default:
        if (mech != CKM_EC_KEY_PAIR_GEN) {
            TRACE_ERROR("curve only supported with CKM_EC_KEY_PAIR_GEN.\n");
            rc = CKR_CURVE_NOT_SUPPORTED;
            goto out;
        }
        pkey_type = EVP_PKEY_EC;
        break;
    }

    ctx = EVP_PKEY_CTX_new_id(pkey_type, NULL);
    if (ctx == NULL) {
        TRACE_ERROR("EVP_PKEY_CTX_new failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        TRACE_ERROR("EVP_PKEY_keygen_init failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (pkey_type == EVP_PKEY_EC) {
        if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, nid) <= 0) {
            TRACE_ERROR("EVP_PKEY_CTX_set_ec_paramgen_curve_nid failed\n");
            rc = CKR_CURVE_NOT_SUPPORTED;
            goto out;
        }
    }

    if (EVP_PKEY_keygen(ctx, &ec_pkey) <= 0) {
        TRACE_ERROR("EVP_PKEY_keygen failed\n");
        if (ERR_GET_REASON(ERR_peek_last_error()) == EC_R_INVALID_CURVE)
            rc = CKR_CURVE_NOT_SUPPORTED;
        else
            rc = CKR_FUNCTION_FAILED;
        goto out;
    }

#if !OPENSSL_VERSION_PREREQ(3, 0)
    ec_key = EVP_PKEY_get0_EC_KEY(ec_pkey);
    if (ec_key == NULL) {
       TRACE_ERROR("EVP_PKEY_get0_EC_KEY failed\n");
       rc = CKR_FUNCTION_FAILED;
       goto out;
   }

    bnctx = BN_CTX_new();
    if (bnctx == NULL) {
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    ecpoint_len = EC_KEY_key2buf(ec_key, POINT_CONVERSION_UNCOMPRESSED,
                                 &ecpoint, bnctx);
    if (ecpoint_len == 0) {
        TRACE_ERROR("Failed to get the EC Point compressed.\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }
#else
    if (!EVP_PKEY_get_octet_string_param(ec_pkey,
                                         pkey_type == EVP_PKEY_EC ?
                                            OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY :
                                            OSSL_PKEY_PARAM_PUB_KEY,
                                         NULL, 0, &ecpoint_len)) {
        TRACE_ERROR("EVP_PKEY_get_octet_string_param failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    ecpoint = OPENSSL_zalloc(ecpoint_len);
    if (ecpoint == NULL) {
        TRACE_ERROR("OPENSSL_zalloc failed\n");
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    if (!EVP_PKEY_get_octet_string_param(ec_pkey,
                                         pkey_type == EVP_PKEY_EC ?
                                            OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY :
                                            OSSL_PKEY_PARAM_PUB_KEY,
                                         ecpoint, ecpoint_len, &ecpoint_len)) {
        TRACE_ERROR("EVP_PKEY_get_octet_string_param failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }
#endif

    if (pkey_type == EVP_PKEY_EC) {
        rc = ber_encode_OCTET_STRING(FALSE, &enc_ecpoint, &enc_ecpoint_len,
                                     ecpoint, ecpoint_len);
        if (rc != CKR_OK) {
            TRACE_DEVEL("ber_encode_OCTET_STRING failed\n");
            goto out;
        }

        rc = build_attribute(CKA_EC_POINT, enc_ecpoint, enc_ecpoint_len,
                             &ec_point_attr);
        if (rc != CKR_OK) {
            TRACE_ERROR("build_attribute for CKA_EC_POINT failed rc=0x%lx\n", rc);
            goto out;
        }
    } else {
        /* Edwards/Montgomery keys have raw CKA_EC_POINT */
        rc = build_attribute(CKA_EC_POINT, ecpoint, ecpoint_len,
                             &ec_point_attr);
        if (rc != CKR_OK) {
            TRACE_ERROR("build_attribute for CKA_EC_POINT failed rc=0x%lx\n", rc);
            goto out;
        }
    }
    rc = template_update_attribute(publ_tmpl, ec_point_attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        free(ec_point_attr);
        goto out;
    }

#if !OPENSSL_VERSION_PREREQ(3, 0)
    d_len = EC_KEY_priv2buf(ec_key, &d);
    if (d_len == 0) {
        TRACE_ERROR("Failed to get the EC private key.\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }
#else
    if (pkey_type == EVP_PKEY_EC) {
        /* EC: private key is a bignum */
        if (!EVP_PKEY_get_bn_param(ec_pkey, OSSL_PKEY_PARAM_PRIV_KEY, &bn_d)) {
            TRACE_ERROR("EVP_PKEY_get_bn_param failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        len = ec_prime_len_from_nid(nid);
        if (len <= 0) {
            TRACE_ERROR("ec_prime_len_from_nid failed\n");
            rc = CKR_CURVE_NOT_SUPPORTED;
            goto out;
        }
        d_len = len;
        d = OPENSSL_zalloc(d_len);
        if (d == NULL) {
            TRACE_ERROR("OPENSSL_zalloc failed\n");
            rc = CKR_HOST_MEMORY;
            goto out;
        }

        BN_bn2binpad(bn_d, d, d_len);
    } else {
        /* Edwards/Montgomery: private key is a octet string */
        d_size = 0;
        if (!EVP_PKEY_get_octet_string_param(ec_pkey, OSSL_PKEY_PARAM_PRIV_KEY,
                                             d, 0, &d_size)) {
            TRACE_ERROR("EVP_PKEY_get_octet_string_param failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
        d_len = d_size;

        d = OPENSSL_zalloc(d_len);
        if (d == NULL) {
            TRACE_ERROR("OPENSSL_zalloc failed\n");
            rc = CKR_HOST_MEMORY;
            goto out;
        }

        if (!EVP_PKEY_get_octet_string_param(ec_pkey, OSSL_PKEY_PARAM_PRIV_KEY,
                                             d, d_size, &d_size)) {
            TRACE_ERROR("EVP_PKEY_get_octet_string_param failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
        d_len = d_size;
    }
#endif

    rc = build_attribute(CKA_VALUE, d, d_len, &value_attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("build_attribute for CKA_VALUE failed, rc=0x%lx\n", rc);
        goto out;
    }
    rc = template_update_attribute(priv_tmpl, value_attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        free(value_attr);
        goto out;
    }

    /* Add CKA_EC_PARAMS to private template also */
    rc = build_attribute(CKA_EC_PARAMS, attr->pValue, attr->ulValueLen,
                         &parms_attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("build_attribute for CKA_EC_PARAMS failed, rc=0x%lx\n",
                     rc);
        goto out;
    }
    rc = template_update_attribute(priv_tmpl, parms_attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        free(parms_attr);
        goto out;
    }

    rc = CKR_OK;

out:
    if (ctx != NULL)
        EVP_PKEY_CTX_free(ctx);
#if !OPENSSL_VERSION_PREREQ(3, 0)
    if (bnctx != NULL)
        BN_CTX_free(bnctx);
#else
    if (bn_d != NULL)
        BN_clear_free(bn_d);
#endif
    if (ec_pkey != NULL)
        EVP_PKEY_free(ec_pkey);
    if (ecpoint != NULL)
        OPENSSL_free(ecpoint);
    if (enc_ecpoint != NULL)
        free(enc_ecpoint);
    if (d != NULL)
        OPENSSL_free(d);

    return rc;
}

CK_RV openssl_specific_ec_sign(STDLL_TokData_t *tokdata,  SESSION *sess,
                               CK_BYTE *in_data, CK_ULONG in_data_len,
                               CK_BYTE *out_data, CK_ULONG *out_data_len,
                               OBJECT *key_obj)
{
    struct openssl_ex_data *ex_data = NULL;
    EVP_PKEY *ec_key = NULL;
    ECDSA_SIG *sig = NULL;
    const BIGNUM *r, *s;
    CK_ULONG privlen, n;
    CK_RV rc = CKR_OK;
    EVP_PKEY_CTX *ctx = NULL;
    size_t siglen;
    CK_BYTE *sigbuf = NULL;
    const unsigned char *p;
    int len;

    UNUSED(tokdata);
    UNUSED(sess);

    *out_data_len = 0;

    rc = openssl_get_ex_data(key_obj, (void **)&ex_data,
                             sizeof(struct openssl_ex_data),
                             openssl_need_wr_lock, NULL);
    if (rc != CKR_OK)
        return rc;

    if (ex_data->pkey == NULL) {
        rc = openssl_make_ec_key_from_template(key_obj->template,
                                               &ex_data->pkey);
        if (rc != CKR_OK)
            goto out;
    }

    ec_key = ex_data->pkey;
    if (EVP_PKEY_up_ref(ec_key) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    ctx = EVP_PKEY_CTX_new(ec_key, NULL);
    if (ctx == NULL) {
        TRACE_ERROR("EVP_PKEY_CTX_new failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (EVP_PKEY_sign_init(ctx) <= 0) {
        TRACE_ERROR("EVP_PKEY_sign_init failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (EVP_PKEY_sign(ctx, NULL, &siglen, in_data, in_data_len) <= 0) {
        TRACE_ERROR("EVP_PKEY_sign failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    sigbuf = malloc(siglen);
    if (sigbuf == NULL) {
        TRACE_ERROR("malloc failed\n");
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    if (EVP_PKEY_sign(ctx, sigbuf, &siglen, in_data, in_data_len) <= 0) {
        TRACE_ERROR("EVP_PKEY_sign failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    p = sigbuf;
    sig = d2i_ECDSA_SIG(NULL, &p, siglen);
    if (sig == NULL) {
        TRACE_ERROR("d2i_ECDSA_SIG failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    ECDSA_SIG_get0(sig, &r, &s);

    len = ec_prime_len_from_pkey(ec_key);
    if (len <= 0) {
        TRACE_ERROR("ec_prime_len_from_pkey failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }
    privlen = len;

    /* Insert leading 0's if r or s shorter than privlen */
    n = privlen - BN_num_bytes(r);
    memset(out_data, 0, n);
    BN_bn2bin(r, &out_data[n]);

    n = privlen - BN_num_bytes(s);
    memset(out_data + privlen, 0x00, n);
    BN_bn2bin(s, &out_data[privlen + n]);

    *out_data_len = 2 * privlen;

out:
    if (sig != NULL)
        ECDSA_SIG_free(sig);
    if (ec_key != NULL)
        EVP_PKEY_free(ec_key);
    if (sigbuf != NULL)
        free(sigbuf);
    if (ctx != NULL)
        EVP_PKEY_CTX_free(ctx);
    object_ex_data_unlock(key_obj);

    return rc;
}

CK_RV openssl_specific_ec_verify(STDLL_TokData_t *tokdata,
                                 SESSION *sess,
                                 CK_BYTE *in_data,
                                 CK_ULONG in_data_len,
                                 CK_BYTE *signature,
                                 CK_ULONG signature_len, OBJECT *key_obj)
{
    struct openssl_ex_data *ex_data = NULL;
    EVP_PKEY *ec_key = NULL;
    CK_ULONG privlen;
    ECDSA_SIG *sig = NULL;
    BIGNUM *r = NULL, *s = NULL;
    CK_RV rc = CKR_OK;
    int len;
    size_t siglen;
    CK_BYTE *sigbuf = NULL;
    EVP_PKEY_CTX *ctx = NULL;

    UNUSED(tokdata);
    UNUSED(sess);

    rc = openssl_get_ex_data(key_obj, (void **)&ex_data,
                             sizeof(struct openssl_ex_data),
                             openssl_need_wr_lock, NULL);
    if (rc != CKR_OK)
        return rc;

    if (ex_data->pkey == NULL) {
        rc = openssl_make_ec_key_from_template(key_obj->template,
                                               &ex_data->pkey);
        if (rc != CKR_OK)
            goto out;
    }

    ec_key = ex_data->pkey;
    if (EVP_PKEY_up_ref(ec_key) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    len = ec_prime_len_from_pkey(ec_key);
    if (len <= 0) {
        TRACE_ERROR("ec_prime_len_from_pkey failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }
    privlen = len;

    if (signature_len < 2 * privlen) {
        TRACE_ERROR("Signature is too short\n");
        rc = CKR_SIGNATURE_LEN_RANGE;
        goto out;
    }

    sig = ECDSA_SIG_new();
    if (sig == NULL) {
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    r = BN_bin2bn(signature, privlen, NULL);
    s = BN_bin2bn(signature + privlen, privlen, NULL);
    if (r == NULL || s == NULL) {
        if (r != NULL)
            BN_free(r);
        if (s != NULL)
            BN_free(s);
        TRACE_ERROR("BN_bin2bn failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (!ECDSA_SIG_set0(sig, r, s)) {
        BN_free(r);
        BN_free(s);
        TRACE_ERROR("ECDSA_SIG_set0 failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    len = i2d_ECDSA_SIG(sig, &sigbuf);
    if (len <= 0) {
        TRACE_ERROR("i2d_ECDSA_SIG failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }
    siglen = len;

    ctx = EVP_PKEY_CTX_new(ec_key, NULL);
    if (ctx == NULL) {
        TRACE_ERROR("EVP_PKEY_CTX_new failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (EVP_PKEY_verify_init(ctx) <= 0) {
        TRACE_ERROR("EVP_PKEY_verify_init failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    rc = EVP_PKEY_verify(ctx, sigbuf, siglen, in_data, in_data_len);
    switch (rc) {
    case 0:
        rc = CKR_SIGNATURE_INVALID;
        break;
    case 1:
        rc = CKR_OK;
        break;
    default:
        rc = CKR_FUNCTION_FAILED;
        break;
    }

out:
    if (sig != NULL)
        ECDSA_SIG_free(sig);
    if (ec_key != NULL)
        EVP_PKEY_free(ec_key);
    if (sigbuf != NULL)
        OPENSSL_free(sigbuf);
    if (ctx != NULL)
        EVP_PKEY_CTX_free(ctx);
    object_ex_data_unlock(key_obj);

    return rc;
}

#if OPENSSL_VERSION_PREREQ(3, 0)
static CK_RV build_edwards_params(CK_MECHANISM *mech, EVP_PKEY *ed_key,
                                  OSSL_PARAM params[3])
{
    CK_EDDSA_PARAMS* eddsa_params;
    int i = 0;

    if (mech->ulParameterLen == sizeof(CK_EDDSA_PARAMS) &&
        mech->pParameter != NULL) {
        eddsa_params = mech->pParameter;

        if (eddsa_params->ulContextDataLen != 0 &&
            eddsa_params->pContextData == NULL) {
            TRACE_ERROR("Invalid mechanism parameter contents\n");
            return CKR_MECHANISM_PARAM_INVALID;
        }

        if (eddsa_params->phFlag) {
#ifdef OSSL_SIGNATURE_PARAM_INSTANCE
            if (EVP_PKEY_is_a(ed_key, "Ed25519"))
                params[i++] = OSSL_PARAM_construct_utf8_string(
                                        OSSL_SIGNATURE_PARAM_INSTANCE,
                                        SN_Ed25519ph, strlen(SN_Ed25519ph));
            else
                params[i++] = OSSL_PARAM_construct_utf8_string(
                                        OSSL_SIGNATURE_PARAM_INSTANCE,
                                        SN_Ed448ph, strlen(SN_Ed448ph));
#else
            TRACE_ERROR("OpenSSL does not support the Edwards Instance "
                        "parameter\n");
            return CKR_MECHANISM_PARAM_INVALID;
#endif
        } else {
            if (EVP_PKEY_is_a(ed_key, "Ed25519")) {
                if (eddsa_params->pContextData != NULL &&
                    eddsa_params->ulContextDataLen > 0) {
#ifdef OSSL_SIGNATURE_PARAM_INSTANCE
                    params[i++] = OSSL_PARAM_construct_utf8_string(
                                        OSSL_SIGNATURE_PARAM_INSTANCE,
                                        SN_Ed25519ctx, strlen(SN_Ed25519ctx));
#else
                    TRACE_ERROR("OpenSSL does not support the Edwards Instance "
                                "parameter\n");
                    return CKR_MECHANISM_PARAM_INVALID;
#endif
                } else {
#ifdef OSSL_SIGNATURE_PARAM_INSTANCE
                    params[i++] = OSSL_PARAM_construct_utf8_string(
                                        OSSL_SIGNATURE_PARAM_INSTANCE,
                                        SN_Ed25519, strlen(SN_Ed25519));
#endif
                }
            } else {
#ifdef OSSL_SIGNATURE_PARAM_INSTANCE
                params[i++] = OSSL_PARAM_construct_utf8_string(
                                        OSSL_SIGNATURE_PARAM_INSTANCE,
                                        SN_Ed448, strlen(SN_Ed448));
#endif
            }
        }

        if (eddsa_params->pContextData != NULL &&
            eddsa_params->ulContextDataLen > 0) {

            if (eddsa_params->ulContextDataLen > 255) {
                TRACE_ERROR("Max context size is 255 bytes\n");
                return CKR_MECHANISM_PARAM_INVALID;
            }

#ifdef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
            params[i++] = OSSL_PARAM_construct_octet_string(
                                    OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                    eddsa_params->pContextData,
                                    eddsa_params->ulContextDataLen);
#else
            TRACE_ERROR("OpenSSL does not support Edwards Context parameter\n");
            return CKR_MECHANISM_PARAM_INVALID;
#endif
        }
    } else {
        if (EVP_PKEY_is_a(ed_key, "Ed25519")) {
#ifdef OSSL_SIGNATURE_PARAM_INSTANCE
            params[i++] = OSSL_PARAM_construct_utf8_string(
                                    OSSL_SIGNATURE_PARAM_INSTANCE,
                                    SN_Ed25519, strlen(SN_Ed25519));
#endif
        } else {
            TRACE_ERROR("Mechanism parameter is required for Ed448\n");
            return CKR_MECHANISM_PARAM_INVALID;
        }
    }
    params[i++] = OSSL_PARAM_construct_end();


    return CKR_OK;
}
#endif

CK_RV openssl_specific_ec_edwards_sign(STDLL_TokData_t *tokdata,  SESSION *sess,
                                       CK_BYTE *in_data, CK_ULONG in_data_len,
                                       CK_BYTE *out_data,
                                       CK_ULONG *out_data_len,
                                       OBJECT *key_obj, CK_MECHANISM *mech)
{
#if OPENSSL_VERSION_PREREQ(3, 0)
    struct openssl_ex_data *ex_data = NULL;
    EVP_PKEY *ed_key = NULL;
    EVP_MD_CTX *md_ctx = NULL;
    OSSL_PARAM params[3];
    CK_RV rc = CKR_OK;
    size_t siglen;

    UNUSED(tokdata);
    UNUSED(sess);

    rc = openssl_get_ex_data(key_obj, (void **)&ex_data,
                             sizeof(struct openssl_ex_data),
                             openssl_need_wr_lock, NULL);
    if (rc != CKR_OK)
        return rc;

    if (ex_data->pkey == NULL) {
        rc = openssl_make_ec_key_from_template(key_obj->template,
                                               &ex_data->pkey);
        if (rc != CKR_OK)
            goto out;
    }

    ed_key = ex_data->pkey;
    if (EVP_PKEY_up_ref(ed_key) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL) {
        TRACE_ERROR("EVP_MD_CTX_new failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    rc = build_edwards_params(mech, ed_key, params);
    if (rc != CKR_OK)
        goto out;

    if (EVP_DigestSignInit_ex(md_ctx, NULL, NULL, NULL, NULL,
                              ed_key, params) != 1) {
        TRACE_ERROR("EVP_DigestSignInit_ex failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (EVP_DigestSign(md_ctx, NULL, &siglen, in_data, in_data_len) <= 0) {
        TRACE_ERROR("EVP_DigestSign failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (*out_data_len < siglen) {
        TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
        rc = CKR_BUFFER_TOO_SMALL;
        goto out;
    }

    if (EVP_DigestSign(md_ctx, out_data, &siglen, in_data, in_data_len) <= 0) {
        TRACE_ERROR("EVP_DigestSign failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    *out_data_len = siglen;

out:
    if (ed_key != NULL)
        EVP_PKEY_free(ed_key);
    if (md_ctx != NULL)
        EVP_MD_CTX_free(md_ctx);
    object_ex_data_unlock(key_obj);

    return rc;
#else
    UNUSED(tokdata);
    UNUSED(sess);
    UNUSED(in_data);
    UNUSED(in_data_len);
    UNUSED(out_data);
    UNUSED(out_data_len);
    UNUSED(key_obj);
    UNUSED(mech);

    return CKR_MECHANISM_INVALID;
#endif
}

CK_RV openssl_specific_ec_edwards_verify(STDLL_TokData_t *tokdata,
                                         SESSION *sess,
                                         CK_BYTE *in_data, CK_ULONG in_data_len,
                                         CK_BYTE *signature,
                                         CK_ULONG signature_len,
                                         OBJECT *key_obj, CK_MECHANISM *mech)
{
#if OPENSSL_VERSION_PREREQ(3, 0)
    struct openssl_ex_data *ex_data = NULL;
    EVP_PKEY *ed_key = NULL;
    EVP_MD_CTX *md_ctx = NULL;
    OSSL_PARAM params[3];
    CK_RV rc = CKR_OK;

    UNUSED(tokdata);
    UNUSED(sess);

    rc = openssl_get_ex_data(key_obj, (void **)&ex_data,
                             sizeof(struct openssl_ex_data),
                             openssl_need_wr_lock, NULL);
    if (rc != CKR_OK)
        return rc;

    if (ex_data->pkey == NULL) {
        rc = openssl_make_ec_key_from_template(key_obj->template,
                                               &ex_data->pkey);
        if (rc != CKR_OK)
            goto out;
    }

    ed_key = ex_data->pkey;
    if (EVP_PKEY_up_ref(ed_key) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL) {
        TRACE_ERROR("EVP_MD_CTX_new failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    rc = build_edwards_params(mech, ed_key, params);
    if (rc != CKR_OK)
        goto out;

    if (EVP_DigestVerifyInit_ex(md_ctx, NULL, NULL, NULL, NULL,
                                ed_key, params) != 1) {
        TRACE_ERROR("EVP_DigestVerifyInit_ex failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    rc = EVP_DigestVerify(md_ctx, signature, signature_len,
                          in_data, in_data_len);
    switch (rc) {
    case 0:
        rc = CKR_SIGNATURE_INVALID;
        break;
    case 1:
        rc = CKR_OK;
        break;
    default:
        TRACE_ERROR("EVP_DigestVerify failed\n");
        rc = CKR_FUNCTION_FAILED;
        break;
    }

out:
    if (ed_key != NULL)
        EVP_PKEY_free(ed_key);
    if (md_ctx != NULL)
        EVP_MD_CTX_free(md_ctx);
    object_ex_data_unlock(key_obj);

    return rc;
#else
    UNUSED(tokdata);
    UNUSED(sess);
    UNUSED(in_data);
    UNUSED(in_data_len);
    UNUSED(signature);
    UNUSED(signature_len);
    UNUSED(key_obj);
    UNUSED(mech);

    return CKR_MECHANISM_INVALID;
#endif
}

CK_RV openssl_specific_ecdh_pkcs_derive(STDLL_TokData_t *tokdata,
                                        CK_BYTE *priv_bytes,
                                        CK_ULONG priv_length,
                                        CK_BYTE *pub_bytes,
                                        CK_ULONG pub_length,
                                        CK_BYTE *secret_value,
                                        CK_ULONG *secret_value_len,
                                        CK_BYTE *oid, CK_ULONG oid_length,
                                        CK_BBOOL cofactor_mode)
{
#if !OPENSSL_VERSION_PREREQ(3, 0)
    EC_KEY *pub = NULL, *priv = NULL;
#else
    OSSL_PARAM_BLD *tmpl = NULL;
#endif
    EVP_PKEY *ec_pub = NULL, *ec_priv = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    size_t secret_len;
    int nid, len;
    CK_RV rc;

    UNUSED(tokdata);

    nid = curve_nid_from_params(oid, oid_length);
    if (nid == NID_undef) {
        TRACE_ERROR("curve not supported by OpenSSL.\n");
        rc = CKR_CURVE_NOT_SUPPORTED;
        goto out;
    }

#if !OPENSSL_VERSION_PREREQ(3, 0)
    rc = make_ec_key_from_params(oid, oid_length, &priv);
    if (rc != CKR_OK) {
        TRACE_DEVEL("make_ec_key_from_params failed\n");
        goto out;
    }
#else
    tmpl = OSSL_PARAM_BLD_new();
    if (tmpl == NULL) {
        TRACE_ERROR("OSSL_PARAM_BLD_new failed\n");
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    if (!OSSL_PARAM_BLD_push_utf8_string(tmpl, OSSL_PKEY_PARAM_GROUP_NAME,
                                         OBJ_nid2sn(nid), 0)) {
        TRACE_ERROR("OSSL_PARAM_BLD_push_utf8_string failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }
#endif

#if !OPENSSL_VERSION_PREREQ(3, 0)
    rc = fill_ec_key_from_privkey(priv, priv_bytes, priv_length, &ec_priv);
#else
    rc = fill_ec_key_from_privkey(tmpl, priv_bytes, priv_length, nid, &ec_priv);
#endif
    if (rc != CKR_OK) {
        TRACE_DEVEL("fill_ec_key_from_privkey failed\n");
        goto out;
    }
#if !OPENSSL_VERSION_PREREQ(3, 0)
    priv = NULL;
#else
    OSSL_PARAM_BLD_free(tmpl);
    tmpl = NULL;
#endif

#if !OPENSSL_VERSION_PREREQ(3, 0)
    rc = make_ec_key_from_params(oid, oid_length, &pub);
    if (rc != CKR_OK) {
        TRACE_DEVEL("make_ec_key_from_params failed\n");
        goto out;
    }
#else
    tmpl = OSSL_PARAM_BLD_new();
    if (tmpl == NULL) {
        TRACE_ERROR("OSSL_PARAM_BLD_new failed\n");
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    if (!OSSL_PARAM_BLD_push_utf8_string(tmpl, OSSL_PKEY_PARAM_GROUP_NAME,
                                         OBJ_nid2sn(nid), 0)) {
        TRACE_ERROR("OSSL_PARAM_BLD_push_utf8_string failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }
#endif

#if !OPENSSL_VERSION_PREREQ(3, 0)
    rc = fill_ec_key_from_pubkey(pub, pub_bytes, pub_length, TRUE, nid,
                                 &ec_pub);
#else
    rc = fill_ec_key_from_pubkey(tmpl, pub_bytes, pub_length, TRUE, nid,
                                 &ec_pub);
#endif
    if (rc != CKR_OK) {
        TRACE_DEVEL("fill_ec_key_from_pubkey failed\n");
        goto out;
    }
#if !OPENSSL_VERSION_PREREQ(3, 0)
    pub = NULL;
#else
    OSSL_PARAM_BLD_free(tmpl);
    tmpl = NULL;
#endif

    ctx = EVP_PKEY_CTX_new(ec_priv, NULL);
    if (ctx == NULL) {
        TRACE_DEVEL("EVP_PKEY_CTX_new failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (EVP_PKEY_derive_init(ctx) <= 0 ||
        EVP_PKEY_derive_set_peer(ctx, ec_pub) <= 0) {
        TRACE_DEVEL("EVP_PKEY_derive_init/EVP_PKEY_derive_set_peer failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    switch (nid) {
    case NID_X25519:
    case NID_X448:
        if (cofactor_mode) {
            TRACE_DEVEL("Cofactor mode does not work with Montgomrey keys\n");
            rc = CKR_KEY_TYPE_INCONSISTENT;
            goto out;
        }
        break;
    default:
        if (EVP_PKEY_CTX_set_ecdh_cofactor_mode(ctx,
                                                cofactor_mode ? 1 : 0) <= 0) {
            TRACE_DEVEL("EVP_PKEY_CTX_set_ecdh_cofactor_mode failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
        break;
    }

    len = ec_prime_len_from_nid(nid);
    if (len <= 0) {
        TRACE_ERROR("ec_prime_len_from_nid failed\n");
        rc = CKR_CURVE_NOT_SUPPORTED;
        goto out;
    }

    if ((CK_ULONG)len > *secret_value_len) {
        TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
        rc = CKR_BUFFER_TOO_SMALL;
        goto out;
    }

    secret_len = len;
    if (EVP_PKEY_derive(ctx, secret_value, &secret_len) <= 0) {
        TRACE_DEVEL("ECDH_compute_key failed\n");
        rc = CKR_FUNCTION_FAILED;
        *secret_value_len = 0;
        goto out;
    }

    *secret_value_len = secret_len;

out:
#if !OPENSSL_VERSION_PREREQ(3, 0)
    if (priv != NULL)
        EC_KEY_free(priv);
    if (pub != NULL)
        EC_KEY_free(pub);
#else
    if (tmpl != NULL)
        OSSL_PARAM_BLD_free(tmpl);
#endif
    if (ec_priv != NULL)
        EVP_PKEY_free(ec_priv);
    if (ec_pub != NULL)
        EVP_PKEY_free(ec_pub);
    if (ctx != NULL)
        EVP_PKEY_CTX_free(ctx);

    return rc;
}

#endif

static const EVP_MD *md_from_mech(CK_MECHANISM *mech)
{
    const EVP_MD *md = NULL;

    switch (mech->mechanism) {
    case CKM_SHA_1:
        md = EVP_sha1();
        break;
    case CKM_SHA224:
        md = EVP_sha224();
        break;
    case CKM_SHA256:
        md = EVP_sha256();
        break;
    case CKM_SHA384:
        md = EVP_sha384();
        break;
    case CKM_SHA512:
        md = EVP_sha512();
        break;
#ifdef NID_sha512_224WithRSAEncryption
    case CKM_SHA512_224:
        md = EVP_sha512_224();
        break;
#endif
#ifdef NID_sha512_256WithRSAEncryption
    case CKM_SHA512_256:
        md = EVP_sha512_256();
        break;
#endif
#ifdef NID_sha3_224
    case CKM_SHA3_224:
    case CKM_IBM_SHA3_224:
        md = EVP_sha3_224();
        break;
#endif
#ifdef NID_sha3_256
    case CKM_SHA3_256:
    case CKM_IBM_SHA3_256:
        md = EVP_sha3_256();
        break;
#endif
#ifdef NID_sha3_384
    case CKM_SHA3_384:
    case CKM_IBM_SHA3_384:
        md = EVP_sha3_384();
        break;
#endif
#ifdef NID_sha3_512
    case CKM_SHA3_512:
    case CKM_IBM_SHA3_512:
        md = EVP_sha3_512();
        break;
#endif
#ifdef NID_shake128
    case CKM_OCK_SHAKE128:
        md = EVP_shake128();
        break;
#endif
#ifdef NID_shake256
    case CKM_OCK_SHAKE256:
        md = EVP_shake256();
        break;
#endif
    default:
        break;
    }

    return md;
}

#if !OPENSSL_VERSION_PREREQ(3, 0)
static EVP_MD_CTX *md_ctx_from_context(DIGEST_CONTEXT *ctx)
{
    const EVP_MD *md;
    EVP_MD_CTX *md_ctx;

    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL)
        return NULL;

    md = md_from_mech(&ctx->mech);
    if (md == NULL ||
        !EVP_DigestInit_ex(md_ctx, md, NULL)) {
        TRACE_ERROR("md_from_mech or EVP_DigestInit_ex failed\n");
        EVP_MD_CTX_free(md_ctx);
        return NULL;
    }

    if (ctx->context_len == 0) {
        ctx->context_len = EVP_MD_meth_get_app_datasize(EVP_MD_CTX_md(md_ctx));
        ctx->context = malloc(ctx->context_len);
        if (ctx->context == NULL) {
            TRACE_ERROR("malloc failed\n");
            EVP_MD_CTX_free(md_ctx);
            ctx->context_len = 0;
            return NULL;
        }

        /* Save context data for later use */
        memcpy(ctx->context,  EVP_MD_CTX_md_data(md_ctx), ctx->context_len);
    } else {
        if (ctx->context_len !=
                (CK_ULONG)EVP_MD_meth_get_app_datasize(EVP_MD_CTX_md(md_ctx))) {
            TRACE_ERROR("context size mismatcht\n");
            return NULL;
        }
        /* restore the MD context data */
        memcpy(EVP_MD_CTX_md_data(md_ctx), ctx->context, ctx->context_len);
    }

    return md_ctx;
}
#endif

#if OPENSSL_VERSION_PREREQ(3, 0)
static void openssl_specific_sha_free(STDLL_TokData_t *tokdata, SESSION *sess,
                                      CK_BYTE *context, CK_ULONG context_len)
{
    UNUSED(tokdata);
    UNUSED(sess);
    UNUSED(context_len);

    EVP_MD_CTX_free((EVP_MD_CTX *)context);
}
#endif

CK_RV openssl_specific_sha_init(STDLL_TokData_t *tokdata, DIGEST_CONTEXT *ctx,
                                CK_MECHANISM *mech)
{
#if !OPENSSL_VERSION_PREREQ(3, 0)
    EVP_MD_CTX *md_ctx;
#else
    const EVP_MD *md;
#endif

    UNUSED(tokdata);

    ctx->mech.ulParameterLen = mech->ulParameterLen;
    ctx->mech.mechanism = mech->mechanism;

#if !OPENSSL_VERSION_PREREQ(3, 0)
    md_ctx = md_ctx_from_context(ctx);
    if (md_ctx == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        return CKR_HOST_MEMORY;
    }

    EVP_MD_CTX_free(md_ctx);
#else
    ctx->context_len = 1;
    ctx->context = (CK_BYTE *)EVP_MD_CTX_new();
    if (ctx->context == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        return CKR_HOST_MEMORY;
    }

    md = md_from_mech(&ctx->mech);
    if (md == NULL ||
        !EVP_DigestInit_ex((EVP_MD_CTX *)ctx->context, md, NULL)) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        EVP_MD_CTX_free((EVP_MD_CTX *)ctx->context);
        ctx->context = NULL;
        ctx->context_len = 0;
        return CKR_FUNCTION_FAILED;
    }

    ctx->state_unsaveable = CK_TRUE;
    ctx->context_free_func = openssl_specific_sha_free;
#endif

    return CKR_OK;
}

CK_RV openssl_specific_sha(STDLL_TokData_t *tokdata, DIGEST_CONTEXT *ctx,
                           CK_BYTE *in_data, CK_ULONG in_data_len,
                           CK_BYTE *out_data, CK_ULONG *out_data_len)
{
    unsigned int len;
    CK_RV rc = CKR_OK;
    CK_ULONG hsize;
#if !OPENSSL_VERSION_PREREQ(3, 0)
    EVP_MD_CTX *md_ctx;
#endif

    UNUSED(tokdata);

    if (!ctx || !ctx->context)
        return CKR_OPERATION_NOT_INITIALIZED;

    if (!in_data || !out_data)
        return CKR_ARGUMENTS_BAD;

#if !OPENSSL_VERSION_PREREQ(3, 0)
    /* Recreate the OpenSSL MD context from the saved context */
    md_ctx = md_ctx_from_context(ctx);
    if (md_ctx == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        return CKR_HOST_MEMORY;
    }

    switch (ctx->mech.mechanism) {
    case CKM_OCK_SHAKE128:
    case CKM_OCK_SHAKE256:
        if (ctx->mech.ulParameterLen != sizeof(CK_ULONG)) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }
        hsize = *(CK_ULONG *)ctx->mech.pParameter;

        if (hsize > UINT_MAX) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }

        if (*out_data_len < hsize) {
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            rc = CKR_BUFFER_TOO_SMALL;
            goto out;
        }

        len = hsize;
        if (!EVP_DigestUpdate(md_ctx, in_data, in_data_len) ||
            !EVP_DigestFinalXOF(md_ctx, out_data, len)) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
        break;
    default:
        if (*out_data_len < (CK_ULONG)EVP_MD_CTX_size(md_ctx))
            return CKR_BUFFER_TOO_SMALL;

        len = *out_data_len;
        if (!EVP_DigestUpdate(md_ctx, in_data, in_data_len) ||
            !EVP_DigestFinal(md_ctx, out_data, &len)) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
    }

    *out_data_len = len;
#else
    switch (ctx->mech.mechanism) {
    case CKM_OCK_SHAKE128:
    case CKM_OCK_SHAKE256:
        if (ctx->mech.ulParameterLen != sizeof(CK_ULONG)) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }
        hsize = *(CK_ULONG *)ctx->mech.pParameter;

        if (hsize > UINT_MAX) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }

        if (*out_data_len < hsize) {
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            return CKR_BUFFER_TOO_SMALL;
        }

        len = hsize;
        if (!EVP_DigestUpdate((EVP_MD_CTX *)ctx->context, in_data,
                              in_data_len) ||
            !EVP_DigestFinalXOF((EVP_MD_CTX *)ctx->context, out_data, len)) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            return CKR_FUNCTION_FAILED;
        }
        break;
    default:
        if (*out_data_len <
                (CK_ULONG)EVP_MD_CTX_size((EVP_MD_CTX *)ctx->context)) {
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            return CKR_BUFFER_TOO_SMALL;
        }

        len = *out_data_len;
        if (!EVP_DigestUpdate((EVP_MD_CTX *)ctx->context, in_data,
                              in_data_len) ||
            !EVP_DigestFinal((EVP_MD_CTX *)ctx->context, out_data, &len)) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            return CKR_FUNCTION_FAILED;
        }
    }

    *out_data_len = len;
#endif

#if !OPENSSL_VERSION_PREREQ(3, 0)
out:
    EVP_MD_CTX_free(md_ctx);
    free(ctx->context);
#else
    EVP_MD_CTX_free((EVP_MD_CTX *)ctx->context);
#endif
    ctx->context = NULL;
    ctx->context_len = 0;
    ctx->context_free_func = NULL;

    return rc;
}

CK_RV openssl_specific_sha_update(STDLL_TokData_t *tokdata, DIGEST_CONTEXT *ctx,
                                  CK_BYTE *in_data, CK_ULONG in_data_len)
{
#if !OPENSSL_VERSION_PREREQ(3, 0)
    EVP_MD_CTX *md_ctx;
#endif

    UNUSED(tokdata);

    if (!ctx || !ctx->context)
        return CKR_OPERATION_NOT_INITIALIZED;

    if (!in_data)
        return CKR_ARGUMENTS_BAD;

#if !OPENSSL_VERSION_PREREQ(3, 0)
    /* Recreate the OpenSSL MD context from the saved context */
    md_ctx = md_ctx_from_context(ctx);
    if (md_ctx == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        return CKR_HOST_MEMORY;
    }

    if (!EVP_DigestUpdate(md_ctx, in_data, in_data_len)) {
        EVP_MD_CTX_free(md_ctx);
        free(ctx->context);
        ctx->context = NULL;
        ctx->context_len = 0;
        ctx->context_free_func = NULL;
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        return CKR_FUNCTION_FAILED;
    }

    /* Save context data for later use */
    memcpy(ctx->context,  EVP_MD_CTX_md_data(md_ctx), ctx->context_len);

    EVP_MD_CTX_free(md_ctx);
#else
    if (!EVP_DigestUpdate((EVP_MD_CTX *)ctx->context, in_data, in_data_len)) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        return CKR_FUNCTION_FAILED;
    }
#endif

    return CKR_OK;
}

CK_RV openssl_specific_sha_final(STDLL_TokData_t *tokdata, DIGEST_CONTEXT *ctx,
                                 CK_BYTE *out_data, CK_ULONG *out_data_len)
{
    unsigned int len;
    CK_RV rc = CKR_OK;
    CK_ULONG hsize;
#if !OPENSSL_VERSION_PREREQ(3, 0)
    EVP_MD_CTX *md_ctx;
#endif

    UNUSED(tokdata);

    if (!ctx || !ctx->context)
        return CKR_OPERATION_NOT_INITIALIZED;

    if (!out_data)
        return CKR_ARGUMENTS_BAD;

#if !OPENSSL_VERSION_PREREQ(3, 0)
    /* Recreate the OpenSSL MD context from the saved context */
    md_ctx = md_ctx_from_context(ctx);
    if (md_ctx == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        return CKR_HOST_MEMORY;
    }

    switch (ctx->mech.mechanism) {
    case CKM_OCK_SHAKE128:
    case CKM_OCK_SHAKE256:
        if (ctx->mech.ulParameterLen != sizeof(CK_ULONG)) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc =  CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }
        hsize = *(CK_ULONG *)ctx->mech.pParameter;

        if (hsize > UINT_MAX) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }

        if (*out_data_len < hsize) {
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            rc = CKR_BUFFER_TOO_SMALL;
            goto out;
        }

        len = hsize;
        if (!EVP_DigestFinalXOF(md_ctx, out_data, len)) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
        break;
    default:
        if (*out_data_len < (CK_ULONG)EVP_MD_CTX_size(md_ctx))
            return CKR_BUFFER_TOO_SMALL;

        len = *out_data_len;
        if (!EVP_DigestFinal(md_ctx, out_data, &len)) {
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
    }

    *out_data_len = len;

out:
    EVP_MD_CTX_free(md_ctx);
    free(ctx->context);
    ctx->context = NULL;
    ctx->context_len = 0;
    ctx->context_free_func = NULL;
#else
    switch (ctx->mech.mechanism) {
    case CKM_OCK_SHAKE128:
    case CKM_OCK_SHAKE256:
        if (ctx->mech.ulParameterLen != sizeof(CK_ULONG)) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }
        hsize = *(CK_ULONG *)ctx->mech.pParameter;

        if (hsize > UINT_MAX) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }

        if (*out_data_len < hsize) {
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            return CKR_BUFFER_TOO_SMALL;
        }

        len = hsize;
        if (!EVP_DigestFinalXOF((EVP_MD_CTX *)ctx->context, out_data, len)) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            return CKR_FUNCTION_FAILED;
        }
        break;
    default:
        if (*out_data_len <
                (CK_ULONG)EVP_MD_CTX_size((EVP_MD_CTX *)ctx->context)) {
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            return CKR_BUFFER_TOO_SMALL;
        }

        len = *out_data_len;
        if (!EVP_DigestFinal((EVP_MD_CTX *)ctx->context, out_data, &len)) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            return CKR_FUNCTION_FAILED;
        }
    }

    *out_data_len = len;

    EVP_MD_CTX_free((EVP_MD_CTX *)ctx->context);
    ctx->context = NULL;
    ctx->context_len = 0;
    ctx->context_free_func = NULL;
#endif

    return rc;
}

CK_RV openssl_specific_shake_key_derive(STDLL_TokData_t *tokdata, SESSION *sess,
                                        CK_MECHANISM *mech,
                                        OBJECT *base_key_obj,
                                        CK_KEY_TYPE base_key_type,
                                        OBJECT *derived_key_obj,
                                        CK_KEY_TYPE derived_key_type,
                                        CK_ULONG derived_key_len)
{
    CK_ATTRIBUTE *base_key_value = NULL;
    CK_ATTRIBUTE *value_attr = NULL, *vallen_attr = NULL;
    CK_BYTE *derived_key_value = NULL;
    EVP_MD_CTX *ctx = NULL;
    const EVP_MD *md = NULL;
    CK_ULONG i;
    CK_RV rc;

    UNUSED(tokdata);
    UNUSED(sess);
    UNUSED(base_key_type);

    rc = template_attribute_get_non_empty(base_key_obj->template,
                                          CKA_VALUE, &base_key_value);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_VALUE for the base key.\n");
        return rc;
    }

    derived_key_value = malloc(derived_key_len);
    if (derived_key_value == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    switch (mech->mechanism) {
    case CKM_SHAKE_128_KEY_DERIVATION:
        md = EVP_shake128();
        break;
    case CKM_SHAKE_256_KEY_DERIVATION:
        md = EVP_shake256();
        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
        goto out;
    }

    if (md == NULL ||
        !EVP_DigestInit_ex(ctx, md, NULL) ||
        !EVP_DigestUpdate(ctx, base_key_value->pValue,
                          base_key_value->ulValueLen) ||
        !EVP_DigestFinalXOF(ctx, derived_key_value, derived_key_len)) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    /* DES keys must have odd parity set on every byte */
    if (derived_key_type == CKK_DES || derived_key_type == CKK_DES2 ||
        derived_key_type == CKK_DES3) {
        for (i = 0; i < derived_key_len; i++)
            derived_key_value[i] = parity_adjust(derived_key_value[i]);
    }

    rc = build_attribute(CKA_VALUE, derived_key_value, derived_key_len,
                         &value_attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to build the attribute from CKA_VALUE, rc=0x%lx.\n",
                    rc);
        goto out;
    }

    switch (derived_key_type) {
    case CKK_GENERIC_SECRET:
    case CKK_SHA_1_HMAC:
    case CKK_SHA256_HMAC:
    case CKK_SHA384_HMAC:
    case CKK_SHA512_HMAC:
    case CKK_SHA224_HMAC:
    case CKK_SHA3_224_HMAC:
    case CKK_SHA3_256_HMAC:
    case CKK_SHA3_384_HMAC:
    case CKK_SHA3_512_HMAC:
    case CKK_SHA512_224_HMAC:
    case CKK_SHA512_256_HMAC:
    case CKK_AES:
    case CKK_AES_XTS:
        /* Supply CKA_VALUE_LEN since this is required for those key types */
        rc = build_attribute(CKA_VALUE_LEN, (CK_BYTE*)&derived_key_len,
                             sizeof(derived_key_len), &vallen_attr);
        if (rc != CKR_OK) {
            TRACE_ERROR("Failed to build the attribute from CKA_VALUE_LEN, "
                        "rc=0x%lx.\n", rc);
            goto out;
        }
        break;
    case CKK_DES:
        if (des_check_weak_key(derived_key_value)) {
            TRACE_ERROR("Derived key is a weak DES key\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
        break;
    default:
        break;
    }

    rc = template_update_attribute(derived_key_obj->template, value_attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_update_attribute failed\n");
        goto out;
    }
    value_attr = NULL;

    if (vallen_attr != NULL) {
        rc = template_update_attribute(derived_key_obj->template, vallen_attr);
        if (rc != CKR_OK) {
            TRACE_ERROR("template_update_attribute failed\n");
            goto out;
        }
        vallen_attr = NULL;
    }

out:
    if (ctx != NULL)
        EVP_MD_CTX_free(ctx);

    if (derived_key_value != NULL) {
        OPENSSL_cleanse(derived_key_value, derived_key_len);
        free(derived_key_value);
    }

    if (value_attr != NULL)
        free(value_attr);
    if (vallen_attr != NULL)
        free(vallen_attr);

    return rc;
}

static const EVP_CIPHER *openssl_cipher_from_mech(CK_MECHANISM_TYPE mech,
                                                  CK_ULONG keylen,
                                                  CK_KEY_TYPE keytype)
{
    switch (mech) {
    case CKM_DES_ECB:
        if (keytype == CKK_DES && keylen == DES_KEY_SIZE)
            return EVP_des_ecb();
        break;
    case CKM_DES_CBC:
        if (keytype == CKK_DES && keylen == DES_KEY_SIZE)
            return EVP_des_cbc();
        break;
    case CKM_DES3_ECB:
        if (keytype == CKK_DES2 && keylen == DES_KEY_SIZE * 2)
            return EVP_des_ede_ecb();
        if (keytype == CKK_DES3 && keylen == DES_KEY_SIZE * 3)
            return EVP_des_ede3_ecb();
        break;
    case CKM_DES3_CBC:
        if (keytype == CKK_DES2 && keylen == DES_KEY_SIZE * 2)
            return EVP_des_ede_cbc();
        if (keytype == CKK_DES3 && keylen == DES_KEY_SIZE * 3)
            return EVP_des_ede3_cbc();
        break;
    case CKM_DES_OFB64:
        if (keytype == CKK_DES && keylen == DES_KEY_SIZE)
            return EVP_des_ofb();
        if (keytype == CKK_DES2 && keylen == DES_KEY_SIZE * 2)
            return EVP_des_ede_ofb();
        if (keytype == CKK_DES3 && keylen == DES_KEY_SIZE * 3)
            return EVP_des_ede3_ofb();
        break;
    case CKM_DES_CFB8:
        if (keytype == CKK_DES && keylen == DES_KEY_SIZE)
            return EVP_des_cfb8();
        if (keytype == CKK_DES3 && keylen == DES_KEY_SIZE * 3)
            return EVP_des_ede3_cfb8();
        break;
    case CKM_DES_CFB64:
        if (keytype == CKK_DES && keylen == DES_KEY_SIZE)
            return EVP_des_cfb64();
        if (keytype == CKK_DES2 && keylen == DES_KEY_SIZE * 2)
            return EVP_des_ede_cfb64();
        if (keytype == CKK_DES3 && keylen == DES_KEY_SIZE * 3)
            return EVP_des_ede3_cfb64();
        break;
    case CKM_AES_ECB:
        if (keytype != CKK_AES)
            break;
        switch (keylen * 8) {
        case 128:
            return EVP_aes_128_ecb();
        case 192:
            return EVP_aes_192_ecb();
        case 256:
            return EVP_aes_256_ecb();
        default:
            break;
        }
        break;
    case CKM_AES_CBC:
        if (keytype != CKK_AES)
            break;
        switch (keylen * 8) {
        case 128:
            return EVP_aes_128_cbc();
        case 192:
            return EVP_aes_192_cbc();
        case 256:
            return EVP_aes_256_cbc();
        default:
            break;
        }
        break;
    case CKM_AES_CTR:
        if (keytype != CKK_AES)
            break;
        switch (keylen * 8) {
        case 128:
            return EVP_aes_128_ctr();
        case 192:
            return EVP_aes_192_ctr();
        case 256:
            return EVP_aes_256_ctr();
        default:
            break;
        }
        break;
    case CKM_AES_OFB:
        if (keytype != CKK_AES)
            break;
        switch (keylen * 8) {
        case 128:
            return EVP_aes_128_ofb();
        case 192:
            return EVP_aes_192_ofb();
        case 256:
            return EVP_aes_256_ofb();
        default:
            break;
        }
        break;
    case CKM_AES_CFB8:
        if (keytype != CKK_AES)
            break;
        switch (keylen * 8) {
        case 128:
            return EVP_aes_128_cfb8();
        case 192:
            return EVP_aes_192_cfb8();
        case 256:
            return EVP_aes_256_cfb8();
        default:
            break;
        }
        break;
    case CKM_AES_CFB128:
        if (keytype != CKK_AES)
            break;
        switch (keylen * 8) {
        case 128:
            return EVP_aes_128_cfb128();
        case 192:
            return EVP_aes_192_cfb128();
        case 256:
            return EVP_aes_256_cfb128();
        default:
            break;
        }
        break;
    case CKM_AES_GCM:
        if (keytype != CKK_AES)
            break;
        switch (keylen * 8) {
        case 128:
            return EVP_aes_128_gcm();
        case 192:
            return EVP_aes_192_gcm();
        case 256:
            return EVP_aes_256_gcm();
        default:
            break;
        }
        break;
    case CKM_AES_XTS:
        if (keytype != CKK_AES_XTS)
            break;
        switch (keylen * 8) {
        case 256:
            return EVP_aes_128_xts();
        case 512:
            return EVP_aes_256_xts();
        default:
            break;
        }
        break;
    case CKM_AES_KEY_WRAP:
        if (keytype != CKK_AES)
            break;
        switch (keylen * 8) {
        case 128:
            return EVP_aes_128_wrap();
        case 192:
            return EVP_aes_192_wrap();
        case 256:
            return EVP_aes_256_wrap();
        default:
            break;
        }
        break;
    case CKM_AES_KEY_WRAP_KWP:
        if (keytype != CKK_AES)
            break;
        switch (keylen * 8) {
        case 128:
            return EVP_aes_128_wrap_pad();
        case 192:
            return EVP_aes_192_wrap_pad();
        case 256:
            return EVP_aes_256_wrap_pad();
        default:
            break;
        }
        break;
    default:
        TRACE_ERROR("mechanism 0x%lx not supported\n", mech);
        return NULL;
    }

    TRACE_ERROR("key length %lu or key type %lu not supported for mech 0x%lx\n",
                            keylen, keytype, mech);
    return NULL;
}

static CK_RV openssl_cipher_perform(OBJECT *key, CK_MECHANISM_TYPE mech,
                                    CK_BYTE *in_data,  CK_ULONG in_data_len,
                                    CK_BYTE *out_data, CK_ULONG *out_data_len,
                                    CK_BYTE *init_v, CK_BYTE *out_v,
                                    CK_BYTE encrypt)
{
    const EVP_CIPHER *cipher = NULL;
    CK_ATTRIBUTE *key_attr = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    CK_KEY_TYPE keytype = 0;
    int blocksize, outlen = 0, outlen2 = 0;
    CK_RV rc;

    rc = template_attribute_get_ulong(key->template, CKA_KEY_TYPE, &keytype);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_KEY_TYPE for the key\n");
        return rc;
    }

    rc = template_attribute_get_non_empty(key->template, CKA_VALUE, &key_attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_VALUE for the key.\n");
        return rc;
    }

    cipher = openssl_cipher_from_mech(mech, key_attr->ulValueLen, keytype);
    if (cipher == NULL) {
        TRACE_ERROR("Cipher not supported.\n");
        return CKR_MECHANISM_INVALID;
    }

#if !OPENSSL_VERSION_PREREQ(3, 0)
    blocksize = EVP_CIPHER_block_size(cipher);
#else
    blocksize = EVP_CIPHER_get_block_size(cipher);
#endif
    if ((mech != CKM_AES_KEY_WRAP_KWP &&
         (mech == CKM_AES_XTS ? in_data_len < AES_BLOCK_SIZE :
                               in_data_len % blocksize)) ||
        in_data_len > INT_MAX) {
        TRACE_ERROR("%s\n", ock_err(ERR_DATA_LEN_RANGE));
        return CKR_DATA_LEN_RANGE;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        return CKR_HOST_MEMORY;
    }

    switch (mech) {
    case CKM_AES_KEY_WRAP:
    case CKM_AES_KEY_WRAP_KWP:
        EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        break;
    }

    if (EVP_CipherInit_ex(ctx, cipher, NULL, key_attr->pValue,
                          init_v, encrypt ? 1 : 0) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_GENERAL_ERROR));
        rc = CKR_GENERAL_ERROR;
        goto done;
    }

    if (EVP_CIPHER_CTX_set_padding(ctx, 0) != 1
        || EVP_CipherUpdate(ctx, out_data, &outlen, in_data, in_data_len) != 1
        || EVP_CipherFinal_ex(ctx, out_data, &outlen2) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_GENERAL_ERROR));
        rc = CKR_GENERAL_ERROR;
        goto done;
    }

    if (out_v != NULL) {
#if !OPENSSL_VERSION_PREREQ(3, 0)
        memcpy(out_v, EVP_CIPHER_CTX_iv(ctx), EVP_CIPHER_CTX_iv_length(ctx));
#else
        ERR_set_mark();
        if (EVP_CIPHER_CTX_get_updated_iv(ctx, out_v,
                                EVP_CIPHER_CTX_get_iv_length(ctx)) != 1) {
            TRACE_ERROR("%s\n", ock_err(ERR_GENERAL_ERROR));
            rc = CKR_GENERAL_ERROR;
            goto done;
        }
        /*
         * Some versions of EVP_CIPHER_CTX_get_updated_iv might add an error
         * like "000003FF8C3F3EA0:error:07800081:common libcrypto routines:
         * set_ptr_internal:param of incompatible type:crypto/params.c:1506:"
         * to the error stack even on sucessfull return.
         * Ignore those errors.
         */
        ERR_pop_to_mark();
#endif
    }

    *out_data_len = outlen + outlen2;
    rc = CKR_OK;

done:
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

CK_RV openssl_cmac_perform(CK_MECHANISM_TYPE mech, CK_BYTE *message,
                           CK_ULONG message_len, OBJECT *key, CK_BYTE *mac,
                           CK_BBOOL first, CK_BBOOL last, CK_VOID_PTR *ctx)
{
    int rc;
    size_t maclen;
    CK_RV rv = CKR_OK;
    CK_ATTRIBUTE *key_attr = NULL;
    const EVP_CIPHER *cipher;
    CK_KEY_TYPE keytype = 0;
    struct cmac_ctx {
#if !OPENSSL_VERSION_PREREQ(3, 0)
        EVP_MD_CTX *mctx;
        EVP_PKEY_CTX *pctx;
        EVP_PKEY *pkey;
#else
        EVP_MAC *mac;
        EVP_MAC_CTX *mctx;
#endif
        int macsize;
    };
    struct cmac_ctx *cmac = NULL;
#if OPENSSL_VERSION_PREREQ(3, 0)
    OSSL_PARAM params[2];
#endif

    if (first) {
        if (key == NULL)
            return CKR_ARGUMENTS_BAD;

        rv = template_attribute_get_ulong(key->template, CKA_KEY_TYPE,
                                          &keytype);
        if (rv != CKR_OK) {
            TRACE_ERROR("Could not find CKA_KEY_TYPE for the key\n");
            goto err;
        }

        rv = template_attribute_get_non_empty(key->template, CKA_VALUE,
                                              &key_attr);
        if (rv != CKR_OK) {
            TRACE_ERROR("Could not find CKA_VALUE for the key.\n");
            goto err;
        }

        switch (mech) {
        case CKM_AES_CMAC:
            cipher = openssl_cipher_from_mech(CKM_AES_CBC,
                                              key_attr->ulValueLen, keytype);
            break;
        case CKM_DES3_CMAC:
            cipher = openssl_cipher_from_mech(CKM_DES3_CBC,
                                              key_attr->ulValueLen,
                                              keytype);
            break;
         default:
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
            rv = CKR_MECHANISM_INVALID;
            goto err;
        }

        if (cipher == NULL) {
            TRACE_ERROR("Cipher not supported.\n");
            rv = CKR_MECHANISM_INVALID;
            goto err;
        }

        cmac = calloc(1, sizeof(*cmac));
        if (cmac == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rv = CKR_HOST_MEMORY;
            goto err;
        }

        cmac->macsize = EVP_CIPHER_block_size(cipher);

#if !OPENSSL_VERSION_PREREQ(3, 0)
        cmac->mctx = EVP_MD_CTX_new();
        if (cmac->mctx == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rv = CKR_HOST_MEMORY;
            goto err;
        }

        cmac->pkey = EVP_PKEY_new_CMAC_key(NULL, key_attr->pValue,
                                           key_attr->ulValueLen, cipher);
        if (cmac->pkey == NULL) {
            TRACE_ERROR("EVP_DigestSignInit failed\n");
            rv = CKR_FUNCTION_FAILED;
            goto err;
        }

        if (EVP_DigestSignInit(cmac->mctx, &cmac->pctx,
                               NULL, NULL, cmac->pkey) != 1) {
            TRACE_ERROR("EVP_DigestSignInit failed\n");
            rv = CKR_FUNCTION_FAILED;
            goto err;
        }
#else
        cmac->mac = EVP_MAC_fetch(NULL, "CMAC", NULL);
        if (cmac->mac == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            rv = CKR_FUNCTION_FAILED;
            goto err;
        }

        cmac->mctx = EVP_MAC_CTX_new(cmac->mac);
        if (cmac->mctx == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rv = CKR_HOST_MEMORY;
            goto err;
        }

        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER,
                                      (char *)EVP_CIPHER_get0_name(cipher), 0);
        params[1] = OSSL_PARAM_construct_end();

        if (!EVP_MAC_init(cmac->mctx, key_attr->pValue, key_attr->ulValueLen,
                          params)) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            rv = CKR_FUNCTION_FAILED;
            goto err;
        }
#endif

        *ctx = cmac;
    }

    cmac = (struct cmac_ctx *)*ctx;
    if (cmac == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rv =  CKR_FUNCTION_FAILED;
        goto err;
    }

#if !OPENSSL_VERSION_PREREQ(3, 0)
    rc = EVP_DigestSignUpdate(cmac->mctx, message, message_len);
#else
    rc = EVP_MAC_update(cmac->mctx, message, message_len);
#endif
    if (rc != 1 || message_len > INT_MAX) {
#if !OPENSSL_VERSION_PREREQ(3, 0)
        TRACE_ERROR("EVP_DigestSignUpdate failed\n");
#else
        TRACE_ERROR("EVP_MAC_update failed\n");
#endif
        rv =  CKR_FUNCTION_FAILED;
        goto err;
    }

    if (last) {
        maclen = cmac->macsize;
#if !OPENSSL_VERSION_PREREQ(3, 0)
        rc = EVP_DigestSignFinal(cmac->mctx, mac, &maclen);
#else
        rc = EVP_MAC_final(cmac->mctx, mac, &maclen, maclen);
#endif
        if (rc != 1) {
#if !OPENSSL_VERSION_PREREQ(3, 0)
            TRACE_ERROR("EVP_DigestSignFinal failed\n");
#else
            TRACE_ERROR("EVP_MAC_final failed\n");
#endif
            rv = CKR_FUNCTION_FAILED;
            goto err;
        }

#if !OPENSSL_VERSION_PREREQ(3, 0)
        EVP_MD_CTX_free(cmac->mctx); /* frees pctx */
        EVP_PKEY_free(cmac->pkey);
#else
        EVP_MAC_CTX_free(cmac->mctx);
        EVP_MAC_free(cmac->mac);
#endif
        free(cmac);
        *ctx = NULL;
    }

    return CKR_OK;
err:
    if (cmac != NULL) {
#if !OPENSSL_VERSION_PREREQ(3, 0)
        if (cmac->mctx != NULL)
            EVP_MD_CTX_free(cmac->mctx); /* frees pctx */
        if (cmac->pkey != NULL)
            EVP_PKEY_free(cmac->pkey);
#else
        if (cmac->mctx != NULL)
            EVP_MAC_CTX_free(cmac->mctx);
        if (cmac->mac != NULL)
            EVP_MAC_free(cmac->mac);
#endif
        free(cmac);
    }
    *ctx = NULL;
    return rv;
}

CK_RV openssl_specific_aes_ecb(STDLL_TokData_t *tokdata,
                               CK_BYTE *in_data,
                               CK_ULONG in_data_len,
                               CK_BYTE *out_data,
                               CK_ULONG *out_data_len,
                               OBJECT *key, CK_BYTE encrypt)
{
    UNUSED(tokdata);

    return openssl_cipher_perform(key, CKM_AES_ECB, in_data, in_data_len,
                                  out_data, out_data_len, NULL, NULL,
                                  encrypt);
}

CK_RV openssl_specific_aes_cbc(STDLL_TokData_t *tokdata,
                               CK_BYTE *in_data,
                               CK_ULONG in_data_len,
                               CK_BYTE *out_data,
                               CK_ULONG *out_data_len,
                               OBJECT *key, CK_BYTE *init_v, CK_BYTE encrypt)
{
    UNUSED(tokdata);

    return openssl_cipher_perform(key, CKM_AES_CBC, in_data, in_data_len,
                                  out_data, out_data_len, init_v, NULL,
                                  encrypt);
}

/*
 * Mask of the bits of byte 'idx' (0 = most significant byte) of a counter
 * block that belong to the counter, i.e. to the 'counter_width' least
 * significant bits of the 128 bit block.
 */
static CK_BYTE aes_ctr_byte_mask(CK_ULONG counter_width, unsigned int idx)
{
    CK_ULONG low_bit = (AES_BLOCK_SIZE - 1 - idx) * 8;

    if (counter_width >= low_bit + 8)
        return 0xff;
    if (counter_width <= low_bit)
        return 0x00;
    return (CK_BYTE)((1u << (counter_width - low_bit)) - 1);
}

/*
 * Number of blocks that can be processed with the current counter value
 * before the counter would overflow (2^counter_width - counter).
 * Returns UINT64_MAX if this number does not fit into 64 bits.
 */
uint64_t aes_ctr_blocks_to_wrap(const CK_BYTE *cb, CK_ULONG counter_width)
{
    uint64_t inv = 0;
    unsigned int i;

    /* inverted counter bits: 2^counter_width - 1 - counter */
    for (i = 0; i < AES_BLOCK_SIZE; i++) {
        CK_BYTE b = ~cb[i] & aes_ctr_byte_mask(counter_width, i);

        if (i < AES_BLOCK_SIZE - 8) {
            if (b != 0)
                return UINT64_MAX;
        } else {
            inv = (inv << 8) | b;
        }
    }

    if (inv == UINT64_MAX)
        return UINT64_MAX;
    return inv + 1;
}

/*
 * Add 'n' to the counter (the 'counter_width' least significant bits) of the
 * counter block. The final post increment of the counter after the last
 * permitted block may wrap around at 2^counter_width, the other (nonce) bits
 * of the block are left unchanged.
 */
static void aes_ctr_add(CK_BYTE *cb, CK_ULONG counter_width, uint64_t n)
{
    CK_BYTE orig[AES_BLOCK_SIZE];
    unsigned int carry = 0, sum, add, i;
    CK_BYTE mask;

    memcpy(orig, cb, sizeof(orig));

    for (i = 0; i < AES_BLOCK_SIZE; i++) {
        unsigned int shift = i * 8;

        add = shift < 64 ? (unsigned int)((n >> shift) & 0xff) : 0;
        sum = cb[AES_BLOCK_SIZE - 1 - i] + add + carry;
        cb[AES_BLOCK_SIZE - 1 - i] = (CK_BYTE)(sum & 0xff);
        carry = sum >> 8;
    }

    for (i = 0; i < AES_BLOCK_SIZE; i++) {
        mask = aes_ctr_byte_mask(counter_width, i);
        cb[i] = (cb[i] & mask) | (orig[i] & ~mask);
    }
}

CK_RV openssl_specific_aes_ctr(STDLL_TokData_t *tokdata,
                               CK_BYTE *in_data,
                               CK_ULONG in_data_len,
                               CK_BYTE *out_data,
                               CK_ULONG *out_data_len,
                               OBJECT *key,
                               CK_BYTE *counterblock,
                               CK_ULONG counter_width, CK_BYTE encrypt)
{
    CK_BYTE cb[AES_BLOCK_SIZE];
    CK_ULONG len = in_data_len;
    uint64_t blocks;
    CK_RV rc;

    UNUSED(tokdata);

    if (counter_width > AES_BLOCK_SIZE * 8 || counter_width == 0) {
        TRACE_ERROR("%s\n", ock_err(ERR_ARGUMENTS_BAD));
        return CKR_ARGUMENTS_BAD;
    }

    /*
     * PKCS#11 does not allow to process more blocks than the counter bits
     * can represent. OpenSSL would continue with the wrapped counter (and
     * would even increment the nonce bits), thus refuse such requests.
     */
    blocks = ((uint64_t)in_data_len + AES_BLOCK_SIZE - 1) / AES_BLOCK_SIZE;
    if (blocks > aes_ctr_blocks_to_wrap(counterblock, counter_width)) {
        TRACE_ERROR("%s\n", ock_err(ERR_DATA_LEN_RANGE));
        return CKR_DATA_LEN_RANGE;
    }

    if (in_data_len == 0) {
        *out_data_len = 0;
        return CKR_OK;
    }

    /* Work on a copy, so that the counter block is only updated on success */
    memcpy(cb, counterblock, sizeof(cb));

    rc = openssl_cipher_perform(key, CKM_AES_CTR, in_data, in_data_len,
                                out_data, &len, cb, NULL, encrypt);
    if (rc != CKR_OK)
        return rc;

    aes_ctr_add(cb, counter_width, blocks);

    *out_data_len = in_data_len;
    memcpy(counterblock, cb, sizeof(cb));

    return CKR_OK;
}

CK_RV openssl_specific_aes_ofb(STDLL_TokData_t *tokdata,
                               CK_BYTE *in_data,
                               CK_ULONG in_data_len,
                               CK_BYTE *out_data,
                               OBJECT *key,
                               CK_BYTE *init_v, CK_BYTE encrypt)
{
    CK_ULONG out_data_len;

    UNUSED(tokdata);

    return openssl_cipher_perform(key, CKM_AES_OFB, in_data, in_data_len,
                                  out_data, &out_data_len, init_v, init_v,
                                  encrypt);
}

CK_RV openssl_specific_aes_cfb(STDLL_TokData_t *tokdata,
                               CK_BYTE *in_data,
                               CK_ULONG in_data_len,
                               CK_BYTE *out_data,
                               OBJECT *key,
                               CK_BYTE *init_v, CK_ULONG cfb_len,
                               CK_BYTE encrypt)
{
    CK_ULONG out_data_len;
    CK_MECHANISM_TYPE mech;

    UNUSED(tokdata);

    switch (cfb_len * 8) {
    case 8:
        mech = CKM_AES_CFB8;
        break;
    case 128:
        mech = CKM_AES_CFB128;
        break;
    default:
        TRACE_ERROR("CFB length %lu not supported\n", cfb_len);
        return CKR_MECHANISM_INVALID;
    }

    return openssl_cipher_perform(key, mech, in_data, in_data_len,
                                  out_data, &out_data_len, init_v, init_v,
                                  encrypt);
}

static void openssl_specific_aes_gcm_free(STDLL_TokData_t *tokdata,
                                          struct _SESSION *sess,
                                          CK_BYTE *context,
                                          CK_ULONG context_len)
{
    AES_GCM_CONTEXT *ctx = (AES_GCM_CONTEXT *)context;

    UNUSED(tokdata);
    UNUSED(sess);
    UNUSED(context_len);

    if (ctx == NULL)
        return;

    if ((EVP_CIPHER_CTX *)ctx->ulClen != NULL)
        EVP_CIPHER_CTX_free((EVP_CIPHER_CTX *)ctx->ulClen);

    free(context);
}

CK_RV openssl_specific_aes_gcm_init(STDLL_TokData_t *tokdata, SESSION *sess,
                                    ENCR_DECR_CONTEXT *ctx, CK_MECHANISM *mech,
                                    CK_OBJECT_HANDLE hkey, CK_BYTE encrypt)
{
    CK_GCM_PARAMS *aes_gcm_param = NULL;
    AES_GCM_CONTEXT *context = NULL;
    OBJECT *key = NULL;
    EVP_CIPHER_CTX *gcm_ctx = NULL;
    CK_ATTRIBUTE *attr = NULL;
    unsigned char akey[32];
    const EVP_CIPHER *cipher = NULL;
    CK_ULONG keylen, tag_len;
    int outlen;
    CK_RV rc;

    UNUSED(sess);

    context = (AES_GCM_CONTEXT *)ctx->context;
    aes_gcm_param = (CK_GCM_PARAMS *)mech->pParameter;

    tag_len = (aes_gcm_param->ulTagBits + 7) / 8;
    if (tag_len > AES_BLOCK_SIZE) {
        TRACE_ERROR("Tag len too large.\n");
        return CKR_MECHANISM_PARAM_INVALID;
    }

    // get the key value
    rc = object_mgr_find_in_map_nocache(tokdata, hkey, &key, READ_LOCK);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to find specified object.\n");
        return rc;
    }
    rc = template_attribute_get_non_empty(key->template, CKA_VALUE, &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_VALUE for the key\n");
        goto done;
    }

    keylen = attr->ulValueLen;
    cipher = openssl_cipher_from_mech(mech->mechanism, keylen, CKK_AES);
    if (cipher == NULL) {
        rc = CKR_MECHANISM_INVALID;
        goto done;
    }

    memcpy(akey, attr->pValue, keylen);

    gcm_ctx = EVP_CIPHER_CTX_new();
    if (gcm_ctx == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }

    if (EVP_CipherInit_ex(gcm_ctx, cipher, NULL, NULL, NULL,
                          encrypt ? 1 : 0) != 1 ||
        EVP_CIPHER_CTX_ctrl(gcm_ctx, EVP_CTRL_AEAD_SET_IVLEN,
                            aes_gcm_param->ulIvLen, NULL) != 1 ||
        EVP_CipherInit_ex(gcm_ctx, NULL, NULL, akey, aes_gcm_param->pIv,
                          encrypt ? 1 : 0) != 1) {
        TRACE_ERROR("GCM context initialization failed\n");
        rc = CKR_GENERAL_ERROR;
        goto done;
    }

    if (aes_gcm_param->ulAADLen > 0) {
        if (EVP_CipherUpdate(gcm_ctx, NULL, &outlen, aes_gcm_param->pAAD,
                             aes_gcm_param->ulAADLen) != 1) {
            TRACE_ERROR("GCM add AAD data failed\n");
            rc = CKR_GENERAL_ERROR;
            goto done;
        }
    }

    /* (Miss-)use the ulClen of AES_GCM_CONTEXT to store the context */
    context->ulClen = (CK_ULONG)gcm_ctx;
    ctx->state_unsaveable = CK_TRUE;
    ctx->context_free_func = openssl_specific_aes_gcm_free;

done:
    object_put(tokdata, key, TRUE);
    key = NULL;

    if (rc != CKR_OK)
        EVP_CIPHER_CTX_free(gcm_ctx);

    OPENSSL_cleanse(akey, sizeof(akey));

    return rc;
}

CK_RV openssl_specific_aes_gcm(STDLL_TokData_t *tokdata, SESSION *sess,
                               ENCR_DECR_CONTEXT *ctx, CK_BYTE *in_data,
                               CK_ULONG in_data_len, CK_BYTE *out_data,
                               CK_ULONG *out_data_len, CK_BYTE encrypt)
{
    AES_GCM_CONTEXT *context = NULL;
    CK_GCM_PARAMS *aes_gcm_param = NULL;
    EVP_CIPHER_CTX *gcm_ctx = NULL;
    CK_RV rc = CKR_OK;
    CK_ULONG tag_len;
    int outlen, finlen;

    UNUSED(tokdata);
    UNUSED(sess);

    context = (AES_GCM_CONTEXT *)ctx->context;
    gcm_ctx = (EVP_CIPHER_CTX *)context->ulClen;
    aes_gcm_param = (CK_GCM_PARAMS *)ctx->mech.pParameter;

    tag_len = (aes_gcm_param->ulTagBits + 7) / 8;

    if (encrypt) {
        /* encrypt */
        if (EVP_CipherUpdate(gcm_ctx, out_data, &outlen,
                             in_data, in_data_len) != 1 ||
            EVP_CipherFinal_ex(gcm_ctx, out_data + outlen, &finlen) != 1) {
            TRACE_ERROR("GCM add plaintext data failed\n");
            rc = CKR_GENERAL_ERROR;
            goto done;
        }

        /* Append the tag to the output */
        if (EVP_CIPHER_CTX_ctrl(gcm_ctx, EVP_CTRL_AEAD_GET_TAG, tag_len,
                                out_data + outlen + finlen) != 1) {
            TRACE_ERROR("GCM get tag failed\n");
            rc = CKR_GENERAL_ERROR;
            goto done;
        }

        *out_data_len = outlen + finlen + tag_len;
    } else {
        /* decrypt data exluding the tag */
        if (EVP_CipherUpdate(gcm_ctx, out_data, &outlen,
                             in_data, in_data_len - tag_len) != 1) {
            TRACE_ERROR("GCM add ciphertext data failed\n");
            rc = CKR_GENERAL_ERROR;
            goto done;
        }

        /* Set the expected tag */
        if (EVP_CIPHER_CTX_ctrl(gcm_ctx, EVP_CTRL_AEAD_SET_TAG, tag_len,
                                in_data + in_data_len - tag_len) != 1) {
            TRACE_ERROR("GCM set tag failed\n");
            rc = CKR_GENERAL_ERROR;
            goto done;
        }

        /* Finalize the decryption */
        if(EVP_CipherFinal_ex(gcm_ctx, out_data + outlen, &finlen) != 1) {
            TRACE_ERROR("GCM finalize decryption failed\n");
            rc = CKR_ENCRYPTED_DATA_INVALID;
            goto done;
        }

        *out_data_len = outlen + finlen;
    }

done:
    EVP_CIPHER_CTX_free(gcm_ctx);
    context->ulClen = (CK_ULONG)NULL;

    return rc;
}

CK_RV openssl_specific_aes_gcm_update(STDLL_TokData_t *tokdata, SESSION *sess,
                                      ENCR_DECR_CONTEXT *ctx, CK_BYTE *in_data,
                                      CK_ULONG in_data_len, CK_BYTE *out_data,
                                      CK_ULONG *out_data_len, CK_BYTE encrypt)
{
    AES_GCM_CONTEXT *context = NULL;
    CK_GCM_PARAMS *aes_gcm_param = NULL;
    EVP_CIPHER_CTX *gcm_ctx = NULL;
    CK_RV rc = CKR_OK;
    CK_ULONG tag_len, len, out_buf_len;
    CK_BYTE *in_copy = NULL;
    int outlen;

    UNUSED(tokdata);
    UNUSED(sess);

    context = (AES_GCM_CONTEXT *)ctx->context;
    gcm_ctx = (EVP_CIPHER_CTX *)context->ulClen;
    aes_gcm_param = (CK_GCM_PARAMS *)ctx->mech.pParameter;

    if (gcm_ctx == NULL)
        return CKR_OPERATION_NOT_INITIALIZED;

    tag_len = (aes_gcm_param->ulTagBits + 7) / 8;

    if (encrypt) {
        /* encrypt */
        if (*out_data_len < in_data_len) {
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            *out_data_len = in_data_len;
            rc = CKR_BUFFER_TOO_SMALL;
            goto done;
        }

        if (EVP_CipherUpdate(gcm_ctx, out_data, &outlen,
                             in_data, in_data_len) != 1) {
            TRACE_ERROR("GCM update failed\n");
            rc = CKR_GENERAL_ERROR;
            goto done;
        }

        *out_data_len = outlen;
    } else {
        /* decrypt */
        out_buf_len = *out_data_len;
        *out_data_len = 0;

        /*
         * Buffered data is written to out_data before in_data is fully
         * read. If the output overlaps the input (e.g. in-place operation),
         * that would clobber input data (ciphertext and tag) not yet
         * consumed. Work on a private copy of the input in this case.
         */
        if (context->len > 0 && in_data_len > 0 && out_data != NULL &&
            (uintptr_t)out_data < (uintptr_t)in_data + in_data_len &&
            (uintptr_t)in_data < (uintptr_t)out_data + out_buf_len) {
            in_copy = malloc(in_data_len);
            if (in_copy == NULL) {
                TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
                rc = CKR_HOST_MEMORY;
                goto done;
            }
            memcpy(in_copy, in_data, in_data_len);
            in_data = in_copy;
        }

        /* Buffer the last tag_len input bytes */
        if (in_data_len >= tag_len) {
            if (out_buf_len < context->len + (in_data_len - tag_len)) {
                TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
                *out_data_len = context->len + (in_data_len - tag_len);
                rc = CKR_BUFFER_TOO_SMALL;
                goto done;
            }

            /* push buffered data */
            if (context->len > 0) {
                if (EVP_CipherUpdate(gcm_ctx, out_data, &outlen,
                                     context->data, context->len) != 1) {
                    TRACE_ERROR("GCM update failed\n");
                    rc = CKR_GENERAL_ERROR;
                    goto done;
                }
                context->len = 0;
                *out_data_len += outlen;
                out_data += outlen;
            }

            /* push input data except tag_len last bytes */
            if (EVP_CipherUpdate(gcm_ctx, out_data, &outlen,
                                 in_data, in_data_len - tag_len) != 1) {
                 TRACE_ERROR("GCM update failed\n");
                 rc = CKR_GENERAL_ERROR;
                 goto done;
             }
             *out_data_len += outlen;
             out_data += outlen;

             /* save tag in buffer */
             memcpy(context->data, in_data + in_data_len - tag_len, tag_len);
             context->len = tag_len;
        } else if (context->len + in_data_len > tag_len) {
            /* push first bytes of buffer */
            len = context->len + in_data_len - tag_len;
            if (out_buf_len < len) {
                TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
                *out_data_len = len;
                rc = CKR_BUFFER_TOO_SMALL;
                goto done;
            }

            if (EVP_CipherUpdate(gcm_ctx, out_data, &outlen,
                                 context->data, len) != 1) {
                TRACE_ERROR("GCM update failed\n");
                rc = CKR_GENERAL_ERROR;
                goto done;
            }
            *out_data_len += outlen;
            out_data += outlen;

            /* move remaining to beginning of buffer */
            memmove(context->data, &context->data[len], context->len - len);
            context->len = context->len - len;

            /* append input data to buffer */
            memcpy(&context->data[context->len], in_data, in_data_len);
            context->len += in_data_len;
        } else {
            /* append input data to buffer */
            memcpy(&context->data[context->len], in_data, in_data_len);
            context->len += in_data_len;
        }
    }

done:
    if (in_copy != NULL)
        free(in_copy);

    return rc;
}

CK_RV openssl_specific_aes_gcm_final(STDLL_TokData_t *tokdata, SESSION *sess,
                                     ENCR_DECR_CONTEXT *ctx, CK_BYTE *out_data,
                                     CK_ULONG *out_data_len, CK_BYTE encrypt)
{
    AES_GCM_CONTEXT *context = NULL;
    CK_GCM_PARAMS *aes_gcm_param = NULL;
    EVP_CIPHER_CTX *gcm_ctx = NULL;
    CK_RV rc = CKR_OK;
    CK_ULONG tag_len;
    int outlen;

    UNUSED(tokdata);
    UNUSED(sess);
    UNUSED(encrypt);

    context = (AES_GCM_CONTEXT *)ctx->context;
    gcm_ctx = (EVP_CIPHER_CTX *)context->ulClen;
    aes_gcm_param = (CK_GCM_PARAMS *)ctx->mech.pParameter;

    if (gcm_ctx == NULL)
        return CKR_OPERATION_NOT_INITIALIZED;

    tag_len = (aes_gcm_param->ulTagBits + 7) / 8;

    if (encrypt) {
        /* encrypt */
        if (context->len == 0) {
            if (EVP_CipherFinal_ex(gcm_ctx, context->data, &outlen) != 1) {
                TRACE_ERROR("GCM finalize encryption failed\n");
                rc = CKR_GENERAL_ERROR;
                goto done;
            }
            if (outlen > 0)
                context->len = outlen;
            else
                context->len = (CK_ULONG)-1; /* no EVP_CipherFinal again */
        }

        outlen = (context->len == (CK_ULONG)-1 ? 0 : context->len);
        if (outlen + tag_len > *out_data_len) {
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            /* Return here, do not cleanup the context */
            *out_data_len = outlen + tag_len;
            return CKR_BUFFER_TOO_SMALL;
        }

        memcpy(out_data, context->data, outlen);

        /* Append the tag to the output */
        if (EVP_CIPHER_CTX_ctrl(gcm_ctx, EVP_CTRL_AEAD_GET_TAG, tag_len,
                                out_data + outlen) != 1) {
            TRACE_ERROR("GCM get tag failed\n");
            rc = CKR_GENERAL_ERROR;
            goto done;
        }

        *out_data_len = outlen + tag_len;
    } else {
        if (context->len < tag_len) {
            TRACE_ERROR("GCM ciphertext does not contain tag data\n");
            rc = CKR_ENCRYPTED_DATA_INVALID;
            goto done;
        }

        if (*out_data_len < AES_BLOCK_SIZE) {
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            /* Return here, do not cleanup the context */
            *out_data_len = AES_BLOCK_SIZE;
            return CKR_BUFFER_TOO_SMALL;
        }

        /* Set the expected tag */
        if (EVP_CIPHER_CTX_ctrl(gcm_ctx, EVP_CTRL_AEAD_SET_TAG, tag_len,
                                context->data) != 1) {
            TRACE_ERROR("GCM set tag failed\n");
            rc = CKR_GENERAL_ERROR;
            goto done;
        }

        /* Finalize the decryption */
        if(EVP_CipherFinal_ex(gcm_ctx, out_data, &outlen) != 1) {
            TRACE_ERROR("GCM finalize decryption failed\n");
            rc = CKR_ENCRYPTED_DATA_INVALID;
            goto done;
        }

        *out_data_len = outlen;
    }

done:
    EVP_CIPHER_CTX_free(gcm_ctx);
    context->ulClen = (CK_ULONG)NULL;

    return rc;
}

CK_RV openssl_specific_aes_mac(STDLL_TokData_t *tokdata, CK_BYTE *message,
                               CK_ULONG message_len, OBJECT *key, CK_BYTE *mac)
{
    CK_BYTE *out_buf;
    CK_ULONG out_len;
    CK_RV rc;

    out_buf = malloc(message_len);
    if (out_buf == NULL) {
        TRACE_ERROR("Malloc failed.\n");
        return CKR_HOST_MEMORY;
    }

    rc = openssl_specific_aes_cbc(tokdata, message, message_len, out_buf,
                                  &out_len, key, mac, 1);

    if (rc == CKR_OK && out_len >= AES_BLOCK_SIZE)
        memcpy(mac, out_buf + out_len - AES_BLOCK_SIZE, AES_BLOCK_SIZE);

    free(out_buf);

    return rc;
}

CK_RV openssl_specific_aes_cmac(STDLL_TokData_t *tokdata, CK_BYTE *message,
                                CK_ULONG message_len, OBJECT *key, CK_BYTE *mac,
                                CK_BBOOL first, CK_BBOOL last, CK_VOID_PTR *ctx)
{
    UNUSED(tokdata);

    return openssl_cmac_perform(CKM_AES_CMAC, message, message_len, key, mac,
                                first, last, ctx);
}

static EVP_CIPHER_CTX *aes_xts_init_ecb_cipher_ctx(const CK_BYTE *key,
                                                   CK_ULONG keylen,
                                                   CK_BBOOL encrypt)
{
    const EVP_CIPHER *cipher;
    EVP_CIPHER_CTX *ctx = NULL;

    if (key == NULL)
        return NULL;

    switch (keylen) {
    case AES_KEY_SIZE_128:
        cipher = EVP_aes_128_ecb();
        break;
    case AES_KEY_SIZE_256:
        cipher = EVP_aes_256_ecb();
        break;
    default:
        TRACE_ERROR("Key size wrong: %lu.\n", keylen);
        return NULL;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        TRACE_ERROR("EVP_CIPHER_CTX_new failed\n");
        return NULL;
    }

    if (EVP_CipherInit_ex(ctx, cipher, NULL, key, NULL,
                  encrypt ? 1 : 0) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        TRACE_ERROR("EVP_CipherInit_ex failed\n");
        return NULL;
    }

    return ctx;
}

static void aes_xts_xor_block(const CK_BYTE *in1, const CK_BYTE *in2,
                              CK_BYTE *out)
{
    CK_ULONG i;

    for (i = 0; i < AES_BLOCK_SIZE; i++)
        out[i] = in1[i] ^ in2[i];
}

static void aes_xts_mult(CK_BYTE *iv)
{
    CK_ULONG c, i;

    for (c = 0, i = 0; i < AES_BLOCK_SIZE; ++i) {
        c += ((CK_ULONG)iv[i]) << 1;
        iv[i] = (CK_BYTE)c;
        c = c >> 8;
    }

    iv[0] ^= (CK_BYTE)(0x87 & (0 - c));
}

struct aes_xts_cb_data {
    EVP_CIPHER_CTX *tweak_ctx;
    EVP_CIPHER_CTX *cipher_ctx;
};

static CK_RV aes_xts_iv_from_tweak(CK_BYTE *tweak, CK_BYTE* iv, void * cb_data)
{
    struct aes_xts_cb_data *data = cb_data;

    if (EVP_Cipher(data->tweak_ctx, iv, tweak, AES_BLOCK_SIZE) <= 0) {
        TRACE_ERROR("EVP_Cipher failed\n");
        return CKR_FUNCTION_FAILED;
    }

    return CKR_OK;
}

static CK_RV aes_xts_cipher_blocks(CK_BYTE *in, CK_BYTE *out, CK_ULONG len,
                                   CK_BYTE *iv, void * cb_data)
{
    struct aes_xts_cb_data *data = cb_data;
    CK_BYTE buf[AES_INIT_VECTOR_SIZE];

    while (len >= AES_BLOCK_SIZE) {
        aes_xts_xor_block(in, iv, buf);

        if (EVP_Cipher(data->cipher_ctx, out, buf, AES_BLOCK_SIZE) <= 0) {
            TRACE_ERROR("EVP_Cipher failed\n");
            return CKR_FUNCTION_FAILED;
        }

        aes_xts_xor_block(out, iv, out);

        in += AES_BLOCK_SIZE;
        out += AES_BLOCK_SIZE;
        len -= AES_BLOCK_SIZE;

        aes_xts_mult(iv);
    }

    return CKR_OK;
}

CK_RV openssl_specific_aes_xts(STDLL_TokData_t *tokdata,
                               CK_BYTE *in_data, CK_ULONG in_data_len,
                               CK_BYTE *out_data, CK_ULONG *out_data_len,
                               OBJECT *key_obj, CK_BYTE *tweak,
                               CK_BOOL encrypt, CK_BBOOL initial,
                               CK_BBOOL final, CK_BYTE* iv)
{
    struct aes_xts_cb_data data = { 0 };
    CK_ATTRIBUTE *key_attr;
    CK_RV rc;

    UNUSED(tokdata);

    if (initial && final)
        return openssl_cipher_perform(key_obj, CKM_AES_XTS,
                                      in_data, in_data_len,
                                      out_data, out_data_len,
                                      tweak, NULL, encrypt);

    rc = template_attribute_get_non_empty(key_obj->template, CKA_VALUE,
                                          &key_attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_VALUE for the key.\n");
        return rc;
    }

    if (initial) {
        data.tweak_ctx = aes_xts_init_ecb_cipher_ctx(
                        (CK_BYTE *)key_attr->pValue + key_attr->ulValueLen / 2,
                        key_attr->ulValueLen / 2, TRUE);
        if (data.tweak_ctx == NULL) {
            TRACE_ERROR("aes_xts_init_ecb_cipher_ctx failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
    }

    data.cipher_ctx = aes_xts_init_ecb_cipher_ctx((CK_BYTE *)key_attr->pValue,
                                                  key_attr->ulValueLen / 2,
                                                  encrypt);
    if (data.cipher_ctx == NULL) {
        TRACE_ERROR("aes_xts_init_ecb_cipher_ctx failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    rc = aes_xts_cipher(in_data, in_data_len, out_data, out_data_len,
                        tweak, encrypt, initial, final, iv,
                        aes_xts_iv_from_tweak,
                        aes_xts_cipher_blocks,
                        &data);

out:
    if (data.tweak_ctx != NULL)
        EVP_CIPHER_CTX_free(data.tweak_ctx);
    if (data.cipher_ctx != NULL)
        EVP_CIPHER_CTX_free(data.cipher_ctx);

    return rc;
}

CK_RV openssl_specific_aes_key_wrap(STDLL_TokData_t *tokdata,
                                    CK_BYTE *in_data, CK_ULONG in_data_len,
                                    CK_BYTE *out_data, CK_ULONG *out_data_len,
                                    OBJECT *key_obj,
                                    CK_BYTE *iv, CK_ULONG iv_len,
                                    CK_BBOOL encrypt, CK_BBOOL pad)
{
    CK_BYTE *buf;
    CK_ULONG buf_len, len;
    CK_RV rc;

    UNUSED(tokdata);

    if (iv != NULL &&
        iv_len != (pad ? AES_KEY_WRAP_KWP_IV_SIZE : AES_KEY_WRAP_IV_SIZE)) {
        TRACE_ERROR("IV len is invalid\n");
        return CKR_MECHANISM_PARAM_INVALID;
    }

    if (encrypt || !pad)
        return openssl_cipher_perform(key_obj, pad ? CKM_AES_KEY_WRAP_KWP :
                                                              CKM_AES_KEY_WRAP,
                                      in_data, in_data_len,
                                      out_data, out_data_len,
                                      iv, NULL, encrypt);

    /*
     * The caller's buffer only holds the in_data_len - 8 bytes that KWP can
     * produce, but for wrap modes EVP_CipherUpdate needs room for in_data_len
     * plus one block, and OpenSSL's CRYPTO_128_unwrap_pad wipes in_data_len
     * bytes of the output when the integrity check fails. Unwrap into a
     * buffer of that size and copy the result out.
     */
    buf_len = in_data_len + AES_KEY_WRAP_BLOCK_SIZE;
    buf = malloc(buf_len);
    if (buf == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        return CKR_HOST_MEMORY;
    }

    len = buf_len;
    rc = openssl_cipher_perform(key_obj, CKM_AES_KEY_WRAP_KWP,
                                in_data, in_data_len, buf, &len,
                                iv, NULL, encrypt);
    if (rc == CKR_OK) {
        if (len > *out_data_len) {
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            rc = CKR_BUFFER_TOO_SMALL;
        } else {
            memcpy(out_data, buf, len);
        }
        *out_data_len = len;
    }

    OPENSSL_cleanse(buf, buf_len);
    free(buf);

    return rc;
}

CK_RV openssl_specific_des_ecb(STDLL_TokData_t *tokdata,
                               CK_BYTE *in_data,
                               CK_ULONG in_data_len,
                               CK_BYTE *out_data,
                               CK_ULONG *out_data_len,
                               OBJECT *key, CK_BYTE encrypt)
{
    UNUSED(tokdata);

    return openssl_cipher_perform(key, CKM_DES_ECB, in_data, in_data_len,
                                  out_data, out_data_len, NULL, NULL,
                                  encrypt);
}

CK_RV openssl_specific_des_cbc(STDLL_TokData_t *tokdata,
                               CK_BYTE *in_data,
                               CK_ULONG in_data_len,
                               CK_BYTE *out_data,
                               CK_ULONG *out_data_len,
                               OBJECT *key, CK_BYTE *init_v, CK_BYTE encrypt)
{
    UNUSED(tokdata);

    return openssl_cipher_perform(key, CKM_DES_CBC, in_data, in_data_len,
                                  out_data, out_data_len, init_v, NULL,
                                  encrypt);
}

CK_RV openssl_specific_tdes_ecb(STDLL_TokData_t *tokdata,
                                CK_BYTE *in_data,
                                CK_ULONG in_data_len,
                                CK_BYTE *out_data,
                                CK_ULONG *out_data_len,
                                OBJECT *key, CK_BYTE encrypt)
{
    UNUSED(tokdata);

    return openssl_cipher_perform(key, CKM_DES3_ECB, in_data, in_data_len,
                                  out_data, out_data_len, NULL, NULL,
                                  encrypt);
}

CK_RV openssl_specific_tdes_cbc(STDLL_TokData_t *tokdata,
                                CK_BYTE *in_data,
                                CK_ULONG in_data_len,
                                CK_BYTE *out_data,
                                CK_ULONG *out_data_len,
                                OBJECT *key, CK_BYTE *init_v, CK_BYTE encrypt)
{
    UNUSED(tokdata);

    return openssl_cipher_perform(key, CKM_DES3_CBC, in_data, in_data_len,
                                  out_data, out_data_len, init_v, NULL,
                                  encrypt);
}

CK_RV openssl_specific_tdes_ofb(STDLL_TokData_t *tokdata,
                                CK_BYTE *in_data,
                                CK_ULONG in_data_len,
                                CK_BYTE *out_data,
                                OBJECT *key, CK_BYTE *init_v, CK_BYTE encrypt)
{
    CK_ULONG out_data_len;

    UNUSED(tokdata);

    return openssl_cipher_perform(key, CKM_DES_OFB64, in_data, in_data_len,
                                  out_data, &out_data_len, init_v, init_v,
                                  encrypt);

}

CK_RV openssl_specific_tdes_cfb(STDLL_TokData_t *tokdata,
                                CK_BYTE *in_data,
                                CK_ULONG in_data_len,
                                CK_BYTE *out_data,
                                OBJECT *key,
                                CK_BYTE *init_v, CK_ULONG cfb_len,
                                CK_BYTE encrypt)
{
    CK_ULONG out_data_len;
    CK_MECHANISM_TYPE mech;

    UNUSED(tokdata);

    switch (cfb_len * 8) {
    case 8:
        mech = CKM_DES_CFB8;
        break;
    case 64:
        mech = CKM_DES_CFB64;
        break;
    default:
        TRACE_ERROR("CFB length %lu not supported\n", cfb_len);
        return CKR_MECHANISM_INVALID;
    }

    return openssl_cipher_perform(key, mech, in_data, in_data_len,
                                  out_data, &out_data_len, init_v, init_v,
                                  encrypt);
}

CK_RV openssl_specific_tdes_mac(STDLL_TokData_t *tokdata, CK_BYTE *message,
                                CK_ULONG message_len, OBJECT *key, CK_BYTE *mac)
{
    CK_BYTE *out_buf;
    CK_ULONG out_len;
    CK_RV rc;

    out_buf = malloc(message_len);
    if (out_buf == NULL) {
        TRACE_ERROR("Malloc failed.\n");
        return CKR_HOST_MEMORY;
    }

    rc = openssl_specific_tdes_cbc(tokdata, message, message_len, out_buf,
                                   &out_len, key, mac, 1);

    if (rc == CKR_OK && out_len >= DES_BLOCK_SIZE)
        memcpy(mac, out_buf + out_len - DES_BLOCK_SIZE, DES_BLOCK_SIZE);

    free(out_buf);

    return rc;
}

CK_RV openssl_specific_tdes_cmac(STDLL_TokData_t *tokdata, CK_BYTE *message,
                                 CK_ULONG message_len, OBJECT *key, CK_BYTE *mac,
                                 CK_BBOOL first, CK_BBOOL last, CK_VOID_PTR *ctx)
{
    UNUSED(tokdata);

    return openssl_cmac_perform(CKM_DES3_CMAC, message, message_len, key, mac,
                                first, last, ctx);
}

static void openssl_specific_hmac_free(STDLL_TokData_t *tokdata, SESSION *sess,
                                       CK_BYTE *context, CK_ULONG context_len)
{
    UNUSED(tokdata);
    UNUSED(sess);
    UNUSED(context_len);

    EVP_MD_CTX_destroy((EVP_MD_CTX *)context);
}

CK_RV openssl_specific_hmac_init(STDLL_TokData_t *tokdata,
                                 SIGN_VERIFY_CONTEXT *ctx,
                                 CK_MECHANISM_PTR mech,
                                 CK_OBJECT_HANDLE Hkey)
{
    int rc;
    OBJECT *key = NULL;
    CK_ATTRIBUTE *attr = NULL;
    EVP_MD_CTX *mdctx = NULL;
    EVP_PKEY *pkey = NULL;

    rc = object_mgr_find_in_map1(tokdata, Hkey, &key, READ_LOCK);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to find specified object.\n");
        return rc;
    }

    rc = template_attribute_get_non_empty(key->template, CKA_VALUE, &attr);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_VALUE for the key.\n");
        goto done;
    }

    pkey = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, attr->pValue,
                                attr->ulValueLen);
    if (pkey == NULL) {
        TRACE_ERROR("EVP_PKEY_new_mac_key() failed.\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    mdctx = EVP_MD_CTX_create();
    if (mdctx == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }

    switch (mech->mechanism) {
    case CKM_MD5_HMAC_GENERAL:
    case CKM_MD5_HMAC:
        rc = EVP_DigestSignInit(mdctx, NULL, EVP_md5(), NULL, pkey);
        break;
    case CKM_SHA_1_HMAC_GENERAL:
    case CKM_SHA_1_HMAC:
        rc = EVP_DigestSignInit(mdctx, NULL, EVP_sha1(), NULL, pkey);
        break;
    case CKM_SHA224_HMAC_GENERAL:
    case CKM_SHA224_HMAC:
        rc = EVP_DigestSignInit(mdctx, NULL, EVP_sha224(), NULL, pkey);
        break;
    case CKM_SHA256_HMAC_GENERAL:
    case CKM_SHA256_HMAC:
        rc = EVP_DigestSignInit(mdctx, NULL, EVP_sha256(), NULL, pkey);
        break;
    case CKM_SHA384_HMAC_GENERAL:
    case CKM_SHA384_HMAC:
        rc = EVP_DigestSignInit(mdctx, NULL, EVP_sha384(), NULL, pkey);
        break;
    case CKM_SHA512_HMAC_GENERAL:
    case CKM_SHA512_HMAC:
        rc = EVP_DigestSignInit(mdctx, NULL, EVP_sha512(), NULL, pkey);
        break;
#ifdef NID_sha512_224WithRSAEncryption
    case CKM_SHA512_224_HMAC_GENERAL:
    case CKM_SHA512_224_HMAC:
        rc = EVP_DigestSignInit(mdctx, NULL, EVP_sha512_224(), NULL, pkey);
        break;
#endif
#ifdef NID_sha512_256WithRSAEncryption
    case CKM_SHA512_256_HMAC_GENERAL:
    case CKM_SHA512_256_HMAC:
        rc = EVP_DigestSignInit(mdctx, NULL, EVP_sha512_256(), NULL, pkey);
        break;
#endif
#ifdef NID_sha3_224
    case CKM_SHA3_224_HMAC:
    case CKM_SHA3_224_HMAC_GENERAL:
    case CKM_IBM_SHA3_224_HMAC:
        rc = EVP_DigestSignInit(mdctx, NULL, EVP_sha3_224(), NULL, pkey);
        break;
#endif
#ifdef NID_sha3_256
    case CKM_SHA3_256_HMAC:
    case CKM_SHA3_256_HMAC_GENERAL:
    case CKM_IBM_SHA3_256_HMAC:
        rc = EVP_DigestSignInit(mdctx, NULL, EVP_sha3_256(), NULL, pkey);
        break;
#endif
#ifdef NID_sha3_384
    case CKM_SHA3_384_HMAC:
    case CKM_SHA3_384_HMAC_GENERAL:
    case CKM_IBM_SHA3_384_HMAC:
        rc = EVP_DigestSignInit(mdctx, NULL, EVP_sha3_384(), NULL, pkey);
        break;
#endif
#ifdef NID_sha3_512
    case CKM_SHA3_512_HMAC:
    case CKM_SHA3_512_HMAC_GENERAL:
    case CKM_IBM_SHA3_512_HMAC:
        rc = EVP_DigestSignInit(mdctx, NULL, EVP_sha3_512(), NULL, pkey);
        break;
#endif
    default:
        EVP_MD_CTX_destroy(mdctx);
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
        goto done;
    }

    if (rc != 1) {
        EVP_MD_CTX_destroy(mdctx);
        ctx->context = NULL;
        TRACE_ERROR("EVP_DigestSignInit failed.\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    } else {
        ctx->context = (CK_BYTE *) mdctx;
        ctx->context_free_func = openssl_specific_hmac_free;
        ctx->state_unsaveable = TRUE;
    }

    rc = CKR_OK;
done:
    if (pkey != NULL)
        EVP_PKEY_free(pkey);

    object_put(tokdata, key, TRUE);
    key = NULL;
    return rc;
}

CK_RV openssl_specific_hmac(SIGN_VERIFY_CONTEXT *ctx, CK_BYTE *in_data,
                            CK_ULONG in_data_len, CK_BYTE *signature,
                            CK_ULONG *sig_len, CK_BBOOL sign)
{
    int rc;
    size_t mac_len, len;
    unsigned char mac[MAX_SHA_HASH_SIZE];
    EVP_MD_CTX *mdctx = NULL;
    CK_RV rv = CKR_OK;
    CK_BBOOL general = FALSE;
    CK_MECHANISM_TYPE digest_mech;
    CK_ULONG mac_len2;

    if (!ctx || !ctx->context) {
        TRACE_ERROR("%s received bad argument(s)\n", __func__);
        return CKR_FUNCTION_FAILED;
    }

    if (sign && !sig_len) {
        TRACE_ERROR("%s received bad argument(s)\n", __func__);
        return CKR_FUNCTION_FAILED;
    }

    rc = get_hmac_digest(ctx->mech.mechanism, &digest_mech, &general);
    if (rc != CKR_OK) {
        TRACE_ERROR("%s get_hmac_digest failed\n", __func__);
        return rc;
    }

    rc = get_sha_size(digest_mech, &mac_len2);
    if (rc != CKR_OK) {
        TRACE_ERROR("%s get_sha_size failed\n", __func__);
        return rc;
    }
    mac_len = mac_len2;

    mdctx = (EVP_MD_CTX *) ctx->context;

    rc = EVP_DigestSignUpdate(mdctx, in_data, in_data_len);
    if (rc != 1) {
        TRACE_ERROR("EVP_DigestSignUpdate failed.\n");
        rv = CKR_FUNCTION_FAILED;
        goto done;
    }

    rc = EVP_DigestSignFinal(mdctx, mac, &mac_len);
    if (rc != 1) {
        TRACE_ERROR("EVP_DigestSignFinal failed.\n");
        rv = CKR_FUNCTION_FAILED;
        goto done;
    }

    if (sign) {
        if (general)
            *sig_len = *(CK_ULONG *) ctx->mech.pParameter;
        else
            *sig_len = mac_len;

        memcpy(signature, mac, *sig_len);

    } else {
        if (general)
            len = *(CK_ULONG *) ctx->mech.pParameter;
        else
            len = mac_len;

        if (CRYPTO_memcmp(signature, mac, len) != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
            rv = CKR_SIGNATURE_INVALID;
        }
    }
done:
    EVP_MD_CTX_destroy(mdctx);
    ctx->context = NULL;

    return rv;
}

CK_RV openssl_specific_hmac_update(SIGN_VERIFY_CONTEXT *ctx, CK_BYTE *in_data,
                                   CK_ULONG in_data_len, CK_BBOOL sign)
{
    int rc;
    EVP_MD_CTX *mdctx = NULL;
    CK_RV rv = CKR_OK;

    UNUSED(sign);

    if (!ctx || !ctx->context)
        return CKR_OPERATION_NOT_INITIALIZED;

    mdctx = (EVP_MD_CTX *) ctx->context;

    rc = EVP_DigestSignUpdate(mdctx, in_data, in_data_len);
    if (rc != 1) {
        TRACE_ERROR("EVP_DigestSignUpdate failed.\n");
        rv = CKR_FUNCTION_FAILED;
    } else {
        return CKR_OK;
    }

    EVP_MD_CTX_destroy(mdctx);
    ctx->context = NULL;
    return rv;
}

CK_RV openssl_specific_hmac_final(SIGN_VERIFY_CONTEXT *ctx, CK_BYTE *signature,
                                  CK_ULONG *sig_len, CK_BBOOL sign)
{
    int rc;
    size_t mac_len, len;
    unsigned char mac[MAX_SHA_HASH_SIZE];
    EVP_MD_CTX *mdctx = NULL;
    CK_RV rv = CKR_OK;
    CK_BBOOL general = FALSE;
    CK_MECHANISM_TYPE digest_mech;
    CK_ULONG mac_len2;

    if (!ctx || !ctx->context)
        return CKR_OPERATION_NOT_INITIALIZED;

    if (sign && !sig_len) {
        TRACE_ERROR("%s received bad argument(s)\n", __func__);
        return CKR_FUNCTION_FAILED;
    }

    rc = get_hmac_digest(ctx->mech.mechanism, &digest_mech, &general);
    if (rc != CKR_OK) {
        TRACE_ERROR("%s get_hmac_digest failed\n", __func__);
        return rc;
    }

    rc = get_sha_size(digest_mech, &mac_len2);
    if (rc != CKR_OK) {
        TRACE_ERROR("%s get_sha_size failed\n", __func__);
        return rc;
    }
    mac_len = mac_len2;

    if (signature == NULL) {
        if (sign) {
            if (general)
                *sig_len = *(CK_ULONG *) ctx->mech.pParameter;
            else
                *sig_len = (CK_ULONG) mac_len;
        }
        return CKR_OK;
    }

    if (sign) {
        len = general ? *(CK_ULONG *)ctx->mech.pParameter : mac_len;
        if (*sig_len < len) {
            *sig_len = len;
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            return CKR_BUFFER_TOO_SMALL;
        }
    }

    mdctx = (EVP_MD_CTX *) ctx->context;

    rc = EVP_DigestSignFinal(mdctx, mac, &mac_len);
    if (rc != 1) {
        TRACE_ERROR("EVP_DigestSignFinal failed.\n");
        rv = CKR_FUNCTION_FAILED;
        goto done;
    }

    if (sign) {
        if (general)
            *sig_len = *(CK_ULONG *) ctx->mech.pParameter;
        else
            *sig_len = mac_len;

        memcpy(signature, mac, *sig_len);

    } else {
        if (general)
            len = *(CK_ULONG *) ctx->mech.pParameter;
        else
            len = mac_len;

        if (CRYPTO_memcmp(signature, mac, len) != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_SIGNATURE_INVALID));
            rv = CKR_SIGNATURE_INVALID;
        }
    }
done:
    EVP_MD_CTX_destroy(mdctx);
    ctx->context = NULL;
    return rv;
}

CK_RV calc_rsa_crt_from_me(CK_ATTRIBUTE *modulus, CK_ATTRIBUTE *pub_exp,
                           CK_ATTRIBUTE *priv_exp, CK_ATTRIBUTE **prime1,
                           CK_ATTRIBUTE **prime2, CK_ATTRIBUTE **exponent1,
                           CK_ATTRIBUTE **exponent2, CK_ATTRIBUTE **coef)
{
    BN_CTX *bn_ctx;
    BIGNUM *n, *e, *d, *k, *r, *t, *two, *g, *y, *n_minus_1, *j, *x;
    BIGNUM *p, *q, *dp, *dq, *invq;
    int i, prime_len;
    CK_BYTE *buff = NULL;
    CK_RV rc;

    bn_ctx = BN_CTX_secure_new();
    if (bn_ctx == NULL) {
        TRACE_ERROR("BN_CTX_secure_new failed\n");
        return CKR_FUNCTION_FAILED;
    }

    /* Get modulus as BIGNUM */
    n = BN_CTX_get(bn_ctx);
    if (n == NULL ||
        BN_bin2bn(modulus->pValue, modulus->ulValueLen, n) == NULL) {
        TRACE_ERROR("BN_CTX_get/BN_bin2bn failed for modulus\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /* Get public exponent as BIGNUM */
    e = BN_CTX_get(bn_ctx);
    if (e == NULL ||
        BN_bin2bn(pub_exp->pValue, pub_exp->ulValueLen, e) == NULL) {
        TRACE_ERROR("BN_CTX_get/BN_bin2bn failed for public exponent\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /* Get private exponent as BIGNUM */
    d = BN_CTX_get(bn_ctx);
    if (d == NULL ||
        BN_bin2bn(priv_exp->pValue, priv_exp->ulValueLen, d) == NULL) {
        TRACE_ERROR("BN_CTX_get/BN_bin2bn failed for private exponent\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    BN_set_flags(d, BN_FLG_CONSTTIME);

    n_minus_1 = BN_CTX_get(bn_ctx);
    two = BN_CTX_get(bn_ctx);
    k = BN_CTX_get(bn_ctx);
    r = BN_CTX_get(bn_ctx);
    t = BN_CTX_get(bn_ctx);
    g = BN_CTX_get(bn_ctx);
    y = BN_CTX_get(bn_ctx);
    j = BN_CTX_get(bn_ctx);
    x = BN_CTX_get(bn_ctx);
    p = BN_CTX_get(bn_ctx);
    q = BN_CTX_get(bn_ctx);
    dp = BN_CTX_get(bn_ctx);
    dq = BN_CTX_get(bn_ctx);
    invq = BN_CTX_get(bn_ctx);
    if (n_minus_1 == NULL || two == NULL || k == NULL || r == NULL ||
        t == NULL || g == NULL || y == NULL || j == NULL || x == NULL ||
        p == NULL || q == NULL || dp == NULL || dq == NULL || invq == NULL) {
        TRACE_ERROR("BN_CTX_get failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    if (BN_set_word(two, 2) != 1 ||
        BN_sub(n_minus_1, n, BN_value_one()) != 1) {
        TRACE_ERROR("BN_set_word/BN_sub failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /*
     * Prime-Factor Recovery from n, e and d described in NIST Special
     * Publication 800-56B R2 Recommendation for Pair-Wise Key Establishment
     * Schemes Using Integer Factorization Cryptography in Appendix C.
     */

    /*
     * Note: The secret values (d, k, r, p, q, ...) are flagged with
     * BN_FLG_CONSTTIME, so that OpenSSL uses its constant-time code paths
     * where available. BN_copy() does not propagate this flag, so it needs to
     * be set again on every BIGNUM that receives a secret value via BN_copy().
     * This algorithm is inherently not fully constant-time (random retries,
     * early exits, secret dependent loop count), but this reduces the leakage.
     */

    /* Step 1: Let k = d*e - 1. If k is odd, then go to Step 4. */
    if (BN_mul(k, d, e, bn_ctx) != 1 ||
        BN_sub_word(k, 1) != 1) {
        TRACE_ERROR("BN_mul/BN_sub_word failed for k\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    BN_set_flags(k, BN_FLG_CONSTTIME);

    if (BN_is_odd(k))
        goto step4_fail;

    /*
     * Step 2: Write k as k = (2^t)*r, where r is the largest odd integer
     * dividing k, and t >= 1.
     */
    BN_zero(t);
    if (BN_copy(r, k) == NULL) {
        TRACE_ERROR("BN_set_word/BN_copy failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    BN_set_flags(r, BN_FLG_CONSTTIME);

    do {
        if (BN_rshift1(r, r) != 1 ||
            BN_add_word(t, 1) != 1) {
            TRACE_ERROR("BN_rshift1/BN_add_word failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }
    } while(!BN_is_odd(r));

    /* Step 3: For i = 1 to 100 do: */
    for (i = 1; i <= 100; i++) {
        /* Step 3a: Generate a random integer g in the range [0, n-1] */
#if OPENSSL_VERSION_PREREQ(3, 0)
        if (BN_rand_range_ex(g, n, 0, bn_ctx) != 1) {
#else
        if (BN_rand_range(g, n) != 1) {
#endif
            TRACE_ERROR("BN_rand_range[_ex] failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }

        /* Step 3b: Let y = g^r mod n */
        if (BN_mod_exp(y, g, r, n, bn_ctx) != 1) {
            TRACE_ERROR("BN_mod_exp failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }

        /* Step 3c: If y = 1 or y = n - 1, then step 3g */
        if (BN_cmp(y, BN_value_one()) == 0 || BN_cmp(y,  n_minus_1) == 0)
            goto step_3g;

        /* Step 3d:  For j = 1 to t - 1 do */
        for (BN_one(j); BN_cmp(j, t) < 0; BN_add_word(j, 1)) {
            /* Step 3d1: Let x = y^2 mod n */
            if (BN_mod_exp(x, y, two, n, bn_ctx) != 1) {
               TRACE_ERROR("BN_mod_exp failed\n");
               rc = CKR_FUNCTION_FAILED;
               goto done;
            }

            /* Step 3d2: If x = 1, go to Step 5 */
            if (BN_cmp(x, BN_value_one()) == 0)
                goto step5_success;

            /* Step 3d3: if x = n - 1, goto step 3g */
            if (BN_cmp(x, n_minus_1) == 0)
                goto step_3g;

            /* Step 3d4: Let y = x */
            if (BN_copy(y, x) == NULL) {
                TRACE_ERROR("BN_copy failed\n");
                rc = CKR_FUNCTION_FAILED;
                goto done;
            }
        }

        /* Step 3e: Let x = y^2 mod n. */
        if (BN_mod_exp(x, y, two, n, bn_ctx) != 1) {
           TRACE_ERROR("BN_mod_exp failed\n");
           rc = CKR_FUNCTION_FAILED;
           goto done;
        }

        /* Step 3f: If x = 1, go to Step 5 */
        if (BN_cmp(x, BN_value_one()) == 0)
            goto step5_success;

step_3g:
        /* Step 3g: continue */
        continue;
    }

step4_fail:
    /* Step 4: Output "prime factors not found" and exit */
    TRACE_ERROR("Prime factors not found\n");
    rc = CKR_FUNCTION_FAILED;
    goto done;

step5_success:
    /* Step 5:  Let p = GCD(y - 1, n) and let q = n/p */
    BN_set_flags(y, BN_FLG_CONSTTIME);
    BN_set_flags(p, BN_FLG_CONSTTIME);
    BN_set_flags(q, BN_FLG_CONSTTIME);
    if (BN_sub_word(y, 1) != 1 ||
        BN_gcd(p, y, n, bn_ctx) != 1 ||
        BN_div(q, NULL, n, p, bn_ctx) != 1) {
        TRACE_ERROR("BN_sub_word/BN_gcd/BN_div failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /*
     * Swap if p < q. BN_ucmp() operates in constant time on secret primes
     * when BN_FLG_CONSTTIME is set (since OpenSSL 3.1).
     */
    if (BN_ucmp(p, q) < 0) {
        x = q;
        q = p;
        p = x;
    }

    /* Calculate dp = d mod p-1, dq = d mod q-1 */
    if (BN_copy(dp, p) == NULL ||
        BN_sub_word(dp, 1) != 1) {
        TRACE_ERROR("BN_copy/BN_sub_word failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    BN_set_flags(dp, BN_FLG_CONSTTIME);
    if (BN_div(NULL, dp, d, dp, bn_ctx) != 1) {
        TRACE_ERROR("BN_div failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    if (BN_copy(dq, q) == NULL ||
        BN_sub_word(dq, 1) != 1) {
        TRACE_ERROR("BN_copy/BN_sub_word failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    BN_set_flags(dq, BN_FLG_CONSTTIME);
    if (BN_div(NULL, dq, d, dq, bn_ctx) != 1) {
        TRACE_ERROR("BN_div failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /*
     * qInv = (1/q) mod p = q^(p-2) mod p (p is prime).
     * BN_mod_inverse() is variable-time on secret primes even with
     * BN_FLG_CONSTTIME. We use BN_mod_exp_mont_consttime() with
     * BN_FLG_CONSTTIME set on the exponent.
     */
    if (BN_copy(k, p) == NULL || !BN_sub_word(k, 2)) {
        TRACE_ERROR("Failed to compute p - 2\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    BN_set_flags(k, BN_FLG_CONSTTIME);
    if (!BN_mod_exp_mont_consttime(invq, q, k, p, bn_ctx, NULL)) {
        TRACE_ERROR("BN_mod_exp_mont_consttime failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /*
     * Fermat's little theorem only yields the inverse if p is prime. Verify
     * that qInv * q == 1 (mod p), so that a non-prime factor does not silently
     * result in a wrong CKA_COEFFICIENT. For valid keys the check always
     * succeeds, so only the validity of the key is leaked.
     */
    if (BN_mod_mul(k, invq, q, p, bn_ctx) != 1 || !BN_is_one(k)) {
        TRACE_ERROR("Recovered factor is not prime, qInv is not a modular "
                    "inverse\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /* Add the CRT attributes to the key */
    prime_len = BN_num_bytes(p);
    buff = calloc(prime_len, 1);
    if (buff == NULL) {
        TRACE_DEVEL("calloc failed for buffer\n");
        rc = CKR_HOST_MEMORY;
        goto done;
    }

    if (BN_bn2binpad(p, buff, prime_len) != prime_len) {
        TRACE_DEVEL("BN_bn2binpad failed for p\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    rc = build_attribute(CKA_PRIME_1, buff, prime_len, prime1);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed for CKA_PRIME_1\n");
        goto done;
    }

    memset(buff, 0, prime_len);
    if (BN_bn2binpad(q, buff, prime_len) != prime_len) {
        TRACE_DEVEL("BN_bn2binpad failed for q\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    rc = build_attribute(CKA_PRIME_2, buff, prime_len, prime2);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed for CKA_PRIME_2\n");
        goto done;
    }
    p11_attribute_trim(*prime2);

    memset(buff, 0, prime_len);
    if (BN_bn2binpad(dp, buff, prime_len) != prime_len) {
        TRACE_DEVEL("BN_bn2binpad failed for dp\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    rc = build_attribute(CKA_EXPONENT_1, buff, prime_len, exponent1);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed for CKA_EXPONENT_1\n");
        goto done;
    }
    p11_attribute_trim(*exponent1);

    memset(buff, 0, prime_len);
    if (BN_bn2binpad(dq, buff, prime_len) != prime_len) {
        TRACE_DEVEL("BN_bn2binpad failed for dq\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    rc = build_attribute(CKA_EXPONENT_2, buff, prime_len, exponent2);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed for CKA_EXPONENT_2\n");
        goto done;
    }
    p11_attribute_trim(*exponent2);

    memset(buff, 0, prime_len);
    if (BN_bn2binpad(invq, buff, prime_len) != prime_len) {
        TRACE_DEVEL("BN_bn2binpad failed for qinv\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    rc = build_attribute(CKA_COEFFICIENT, buff, prime_len, coef);
    if (rc != CKR_OK) {
        TRACE_DEVEL("build_attribute failed for CKA_COEFFICIENT\n");
        goto done;
    }
    p11_attribute_trim(*coef);

done:
    BN_CTX_free(bn_ctx);

    if (buff != NULL) {
        OPENSSL_cleanse(buff, prime_len);
        free(buff);
    }
    if (rc != CKR_OK) {
        if (*prime1 != NULL) {
            OPENSSL_cleanse((*prime1)->pValue, (*prime1)->ulValueLen);
            free(*prime1);
            *prime1 = NULL;
        }
        if (*prime2 != NULL) {
            OPENSSL_cleanse((*prime2)->pValue, (*prime2)->ulValueLen);
            free(*prime2);
            *prime2 = NULL;
        }
        if (*exponent1 != NULL) {
            OPENSSL_cleanse((*exponent1)->pValue, (*exponent1)->ulValueLen);
            free(*exponent1);
            *exponent1 = NULL;
        }
        if (*exponent2 != NULL) {
            OPENSSL_cleanse((*exponent2)->pValue, (*exponent2)->ulValueLen);
            free(*exponent2);
            *exponent2 = NULL;
        }
        if (*coef != NULL) {
            OPENSSL_cleanse((*coef)->pValue, (*coef)->ulValueLen);
            free(*coef);
            *coef = NULL;
        }
    }

    return rc;
}

/*
 * Maximum number of attempts to find a blinding value that is coprime to a
 * composite public exponent. A random value is coprime with a high probability,
 * so this is only a safety net that also terminates if e and m are not coprime.
 */
#define RSA_INV_E_MOD_MAX_TRIES     256

/*
 * Calculates r = e^-1 mod m, where e is the public exponent (public, odd, > 1)
 * and m is a secret, non-prime value (e.g. phi(n), p-1 or q-1).
 *
 * BN_mod_inverse() runs a Euclidean algorithm whose number of iterations
 * depends on its operands, even when BN_FLG_CONSTTIME is set. It must thus not
 * be used with the secret m. Instead, use
 *
 *     r = (1 + k * m) / e   with   k = -(m^-1) mod e,   0 < k < e
 *
 * which is an exact division and yields e * r = 1 mod m. The only inversion
 * that is needed is modulo the public e, with t = m mod e as operand:
 *
 * - If e is prime, t^-1 = t^(e-2) mod e (Fermat's little theorem), which is
 *   computed with BN_mod_exp_mont_consttime(). No randomness is used.
 * - Otherwise, t is blinded with a random value s (t^-1 = ((t*s)^-1 * s) mod e)
 *   before it is inverted with BN_mod_inverse(). The blinding is done modulo
 *   the odd, public e, so that a random s is coprime to e with a high
 *   probability. Note that the blinding must NOT be done modulo m (which is
 *   always even), since a random value is then not coprime to m in about half
 *   of the cases. Whether s is coprime to e is determined by the inversion of
 *   t * s itself, so that s is never an operand of a variable-time operation
 *   (such as BN_gcd()), which would defeat the blinding.
 *
 * Returns 1 on success, 0 on failure (also if gcd(e, m) != 1).
 *
 * Note: This relies on the fixed-length BIGNUM operations of OpenSSL, so it is
 * best-effort hardening and not a formal constant-time guarantee.
 */
int rsa_calc_inv_e_mod(BIGNUM *r, const BIGNUM *e, const BIGNUM *m,
                       BN_CTX *ctx)
{
    BIGNUM *t, *s, *w, *u;
    int found = 0, rc = 0, i;

    if (BN_cmp(e, BN_value_one()) <= 0 || !BN_is_odd(e)) {
        TRACE_ERROR("Public exponent must be odd and greater than 1\n");
        return 0;
    }

    BN_CTX_start(ctx);
    t = BN_CTX_get(ctx);
    s = BN_CTX_get(ctx);
    w = BN_CTX_get(ctx);
    u = BN_CTX_get(ctx);
    if (t == NULL || s == NULL || w == NULL || u == NULL) {
        TRACE_ERROR("BN_CTX_get failed\n");
        goto out;
    }

    BN_set_flags(t, BN_FLG_CONSTTIME);
    BN_set_flags(s, BN_FLG_CONSTTIME);
    BN_set_flags(r, BN_FLG_CONSTTIME);

    /* t = m mod e. It must be non-zero, otherwise gcd(e, m) != 1. */
    if (BN_nnmod(t, m, e, ctx) != 1 || BN_is_zero(t)) {
        TRACE_ERROR("BN_nnmod failed or e and m are not coprime\n");
        goto out;
    }

    /* Prime e: u = t^-1 = t^(e-2) mod e, verified by t * u = 1 mod e */
    ERR_set_mark();
    if (BN_copy(s, e) != NULL && BN_sub_word(s, 2) == 1 &&
        BN_mod_exp_mont_consttime(u, t, s, e, ctx, NULL) == 1 &&
        BN_mod_mul(w, t, u, e, ctx) == 1 && BN_is_one(w))
        found = 1;
    ERR_pop_to_mark();

    /* Composite e: u = ((t * s)^-1 * s) mod e with a random blinding value s */
    for (i = 0; !found && i < RSA_INV_E_MOD_MAX_TRIES; i++) {
        if (BN_priv_rand_range(s, e) != 1) {
            TRACE_ERROR("BN_priv_rand_range failed\n");
            goto out;
        }
        if (BN_is_zero(s))
            continue;

        ERR_set_mark();
        if (BN_mod_mul(w, t, s, e, ctx) == 1 &&
            BN_mod_inverse(u, w, e, ctx) != NULL &&
            BN_mod_mul(u, u, s, e, ctx) == 1)
            found = 1;
        ERR_pop_to_mark();
    }
    if (!found) {
        TRACE_ERROR("Failed to invert m mod e, e and m are not coprime\n");
        goto out;
    }

    /* k = -u mod e = e - u, since 0 < u < e */
    if (BN_sub(w, e, u) != 1) {
        TRACE_ERROR("BN_sub failed\n");
        goto out;
    }

    /* r = (1 + k * m) / e, which must be an exact division */
    if (BN_mul(r, w, m, ctx) != 1 ||
        BN_add_word(r, 1) != 1 ||
        BN_div(r, s, r, e, ctx) != 1 ||
        !BN_is_zero(s)) {
        TRACE_ERROR("Failed to compute (1 + k * m) / e\n");
        goto out;
    }

    rc = 1;

out:
    BN_CTX_end(ctx);

    return rc;
}

CK_RV calc_rsa_priv_exp(TEMPLATE *tmpl, CK_BYTE *priv_exp,
                        CK_ULONG priv_exp_len)
{
    CK_ATTRIBUTE *modulus = NULL, *pub_exp = NULL;
    CK_ATTRIBUTE *prime1 = NULL, *prime2 = NULL;
    BN_CTX *bn_ctx;
    BIGNUM *n, *e, *p, *q, *phi, *d;
    CK_RV rc;

    bn_ctx = BN_CTX_secure_new();
    if (bn_ctx == NULL) {
        TRACE_ERROR("BN_CTX_secure_new failed\n");
        return CKR_FUNCTION_FAILED;
    }

    BN_CTX_start(bn_ctx);

    /* Get modulus as BIGNUM */
    rc = template_attribute_get_non_empty(tmpl, CKA_MODULUS, &modulus);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get CKA_MODULUS\n");
        goto done;
    }

    n = BN_CTX_get(bn_ctx);
    if (n == NULL ||
        BN_bin2bn(modulus->pValue, modulus->ulValueLen, n) == NULL) {
        TRACE_ERROR("BN_CTX_get/BN_bin2bn failed for modulus\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    BN_set_flags(n, BN_FLG_CONSTTIME);

    /* Get public exponent as BIGNUM */
    rc = template_attribute_get_non_empty(tmpl, CKA_PUBLIC_EXPONENT, &pub_exp);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get CKA_PUBLIC_EXPONENT\n");
        goto done;
    }

    e = BN_CTX_get(bn_ctx);
    if (e == NULL ||
        BN_bin2bn(pub_exp->pValue, pub_exp->ulValueLen, e) == NULL) {
        TRACE_ERROR("BN_CTX_get/BN_bin2bn failed for public exponent\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    BN_set_flags(e, BN_FLG_CONSTTIME);

    /* Get prime1 as BIGNUM */
    rc = template_attribute_get_non_empty(tmpl, CKA_PRIME_1, &prime1);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get CKA_PRIME_1\n");
        goto done;
    }

    p = BN_CTX_get(bn_ctx);
    if (p == NULL ||
        BN_bin2bn(prime1->pValue, prime1->ulValueLen, p) == NULL) {
        TRACE_ERROR("BN_CTX_get/BN_bin2bn failed for prime1\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    BN_set_flags(p, BN_FLG_CONSTTIME);

    /* Get prime2 as BIGNUM */
    rc = template_attribute_get_non_empty(tmpl, CKA_PRIME_2, &prime2);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get CKA_PRIME_2\n");
        goto done;
    }

    q = BN_CTX_get(bn_ctx);
    if (q == NULL ||
        BN_bin2bn(prime2->pValue, prime2->ulValueLen, q) == NULL) {
        TRACE_ERROR("BN_CTX_get/BN_bin2bn failed for prime2\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    BN_set_flags(q, BN_FLG_CONSTTIME);

    phi = BN_CTX_get(bn_ctx);
    d = BN_CTX_get(bn_ctx);
    if (phi == NULL || d == NULL) {
        TRACE_ERROR("BN_CTX_get failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    BN_set_flags(phi, BN_FLG_CONSTTIME);
    BN_set_flags(d, BN_FLG_CONSTTIME);

    /*
     * phi(n) = (p - 1)(q - 1) = n - p - q + 1
     */
    if (BN_copy(phi, n) == NULL ||
        BN_sub(phi, phi, p) == 0 ||
        BN_sub(phi, phi, q) == 0 ||
        BN_add_word(phi, 1) == 0) {
        TRACE_ERROR("Failed to calculate phi(n)\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /* d = e^-1 mod phi(n), without a variable-time inversion modulo phi(n) */
    if (rsa_calc_inv_e_mod(d, e, phi, bn_ctx) != 1) {
        TRACE_ERROR("Failed to calculate private key part d\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    if (BN_bn2binpad(d, priv_exp, priv_exp_len) <= 0) {
        TRACE_ERROR("BN_bn2binpad failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

done:
    BN_CTX_end(bn_ctx);
    BN_CTX_free(bn_ctx);

    return rc;
}

/*
 * Complete an RSA private key template at object creation time:
 * - Normalize the key into the privileged format (p > q) via
 *   rsa_priv_check_and_swap_pq(), if the CRT components are present.
 * - Calculate CKA_PRIVATE_EXPONENT from the CRT components, if it is
 *   missing.
 * - Calculate the CRT components from n, e and d, if they are missing.
 *
 * The calculated attributes are stored in the template, so that they are
 * saved together with the created object, and thus persisted for token
 * objects. They never need to be recalculated.
 *
 * Because this runs at object creation time, the (not fully constant-time)
 * calculations are not subject to timing attacks: in contrast to a private
 * key operation, there is no attacker-chosen input that is processed
 * together with the key material, whose processing time could be observed
 * by an attacker.
 *
 * On error, a partially completed template may be left behind, but the
 * whole object is discarded by the object creation code in that case.
 */
CK_RV openssl_specific_rsa_complete_key(TEMPLATE *tmpl)
{
    CK_ATTRIBUTE *modulus = NULL, *pub_exp = NULL, *priv_exp = NULL;
    CK_ATTRIBUTE *crt[5] = { NULL, NULL, NULL, NULL, NULL };
    CK_ATTRIBUTE_TYPE crt_types[5] = { CKA_PRIME_1, CKA_PRIME_2,
                                       CKA_EXPONENT_1, CKA_EXPONENT_2,
                                       CKA_COEFFICIENT };
    CK_ATTRIBUTE *attr = NULL;
    CK_BBOOL any_crt = FALSE, all_crt = TRUE;
    CK_BYTE *d_buf = NULL;
    CK_ULONG d_len = 0, i;
    CK_RV rc;

    rc = template_attribute_get_non_empty(tmpl, CKA_MODULUS, &modulus);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_MODULUS for the key.\n");
        return rc;
    }

    rc = template_attribute_get_non_empty(tmpl, CKA_PUBLIC_EXPONENT,
                                          &pub_exp);
    if (rc != CKR_OK) {
        TRACE_ERROR("Could not find CKA_PUBLIC_EXPONENT for the key.\n");
        return rc;
    }

    /* The private exponent and the CRT components are optional here */
    template_attribute_get_non_empty(tmpl, CKA_PRIVATE_EXPONENT, &priv_exp);

    for (i = 0; i < 5; i++) {
        template_attribute_get_non_empty(tmpl, crt_types[i], &crt[i]);
        if (crt[i] != NULL)
            any_crt = TRUE;
        else
            all_crt = FALSE;
    }

    if (any_crt && !all_crt) {
        TRACE_ERROR("Either all CRT attrs must be specified or none of "
                    "them\n");
        return CKR_TEMPLATE_INCONSISTENT;
    }

    if (!all_crt && priv_exp == NULL) {
        TRACE_ERROR("Neither CKA_PRIVATE_EXPONENT nor all CRT attributes "
                    "found for the key.\n");
        return CKR_TEMPLATE_INCOMPLETE;
    }

    if (all_crt) {
        /*
         * Normalize into the privileged format (p > q) before calculating
         * the private exponent. This may swap the types of the prime and
         * exponent attributes in the template, so the local attribute
         * pointers must not be used afterwards.
         */
        rc = rsa_priv_check_and_swap_pq(tmpl);
        if (rc != CKR_OK) {
            TRACE_DEVEL("rsa_priv_check_and_swap_pq failed\n");
            return rc;
        }

        if (priv_exp == NULL) {
            d_len = modulus->ulValueLen;
            d_buf = OPENSSL_secure_zalloc(d_len);
            if (d_buf == NULL) {
                TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
                return CKR_HOST_MEMORY;
            }

            rc = calc_rsa_priv_exp(tmpl, d_buf, d_len);
            if (rc != CKR_OK) {
                TRACE_ERROR("calc_rsa_priv_exp failed\n");
                goto out;
            }

            rc = build_attribute(CKA_PRIVATE_EXPONENT, d_buf, d_len, &attr);
            if (rc != CKR_OK) {
                TRACE_ERROR("build_attribute failed\n");
                goto out;
            }

            /* d is padded to the modulus length, store it trimmed */
            p11_attribute_trim(attr);

            rc = template_update_attribute(tmpl, attr);
            if (rc != CKR_OK) {
                TRACE_ERROR("template_update_attribute failed\n");
                OPENSSL_cleanse(attr->pValue, attr->ulValueLen);
                free(attr);
                goto out;
            }
        }
    } else {
        /*
         * No CRT components, but a private exponent: calculate them. Do not
         * use the pointers to existing template attributes as output, they
         * are owned by the template.
         */
        rc = calc_rsa_crt_from_me(modulus, pub_exp, priv_exp,
                                  &crt[0], &crt[1], &crt[2], &crt[3],
                                  &crt[4]);
        if (rc != CKR_OK) {
            TRACE_ERROR("calc_rsa_crt_from_me failed\n");
            return rc;
        }

        for (i = 0; i < 5; i++) {
            rc = template_update_attribute(tmpl, crt[i]);
            if (rc != CKR_OK) {
                TRACE_ERROR("template_update_attribute failed\n");
                /* Free the attributes not taken over by the template */
                for (; i < 5; i++) {
                    OPENSSL_cleanse(crt[i]->pValue, crt[i]->ulValueLen);
                    free(crt[i]);
                    crt[i] = NULL;
                }
                goto out;
            }
            crt[i] = NULL;
        }
    }

    rc = CKR_OK;

out:
    if (d_buf != NULL)
        OPENSSL_clear_free(d_buf, d_len);

    return rc;
}

CK_RV openssl_specific_rsa_derive_kdk(STDLL_TokData_t *tokdata, OBJECT *key_obj,
                                      const CK_BYTE *in, CK_ULONG inlen,
                                      CK_BYTE *kdk, CK_ULONG kdklen)
{
    CK_ATTRIBUTE *priv_exp_attr = NULL, *modulus = NULL;
    CK_BYTE *priv_exp = NULL, *buf = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mdctx = NULL;
    const EVP_MD *md = NULL;
    size_t md_len;
    unsigned char d_hash[SHA256_HASH_SIZE] = { 0 };
    CK_RV rc;

    UNUSED(tokdata);

    /*
     * The implementation of this function is copied from OpenSSL's function
     * derive_kdk() in crypto/rsa/rsa_ossl.c and is slightly modified to fit to
     * the OpenCryptoki environment.
     * Changes include:
     * - Different variable and define names.
     * - Usage of TRACE_ERROR to report errors and issue debug messages.
     * - Different return codes.
     * - Different code to get the private key component 'd'.
     * - Use of the EVP APIs instead of the internal APIs for Digest and HMAC
     *   operations.
     */

    if (kdklen != SHA256_HASH_SIZE) {
        TRACE_ERROR("KDK length is wrong\n");
        return CKR_ARGUMENTS_BAD;
    }

    rc = template_attribute_get_non_empty(key_obj->template, CKA_MODULUS,
                                          &modulus);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get CKA_MODULUS\n");
        return rc;
    }

    buf = calloc(1, modulus->ulValueLen);
    if (buf == NULL) {
        TRACE_ERROR("Failed to allocate a buffer for private exponent\n");
        return CKR_HOST_MEMORY;
    }

    rc = template_attribute_get_non_empty(key_obj->template,
                                          CKA_PRIVATE_EXPONENT, &priv_exp_attr);
    if (rc != CKR_OK && rc != CKR_TEMPLATE_INCOMPLETE &&
        rc != CKR_ATTRIBUTE_VALUE_INVALID) {
        TRACE_ERROR("Failed to get CKA_PRIVATE_EXPONENT\n");
        goto out;
    }

    if (priv_exp_attr == NULL) {
        /*
         * RSA private keys are completed at object creation time via
         * openssl_specific_rsa_complete_key(), so CKA_PRIVATE_EXPONENT
         * should be available here. Calculate it transiently as a fallback,
         * in case the key object was created by an older version, or by a
         * token that does not complete RSA keys.
         */
        rc = calc_rsa_priv_exp(key_obj->template, buf, modulus->ulValueLen);
        if (rc != CKR_OK) {
            TRACE_ERROR("calc_rsa_priv_exp failed\n");
            goto out;
        }
        priv_exp = buf;
    } else {
        if (priv_exp_attr->ulValueLen < modulus->ulValueLen) {
            memcpy(buf + modulus->ulValueLen - priv_exp_attr->ulValueLen,
                   priv_exp_attr->pValue, priv_exp_attr->ulValueLen);
            priv_exp = buf;
        } else {
            priv_exp = (CK_BYTE *)priv_exp_attr->pValue +
                            priv_exp_attr->ulValueLen - modulus->ulValueLen;
        }
    }

    /*
     * we use hardcoded hash so that migrating between versions that use
     * different hash doesn't provide a Bleichenbacher oracle:
     * if the attacker can see that different versions return different
     * messages for the same ciphertext, they'll know that the message is
     * synthetically generated, which means that the padding check failed
     */
    md = EVP_sha256();
    if (md == NULL) {
        TRACE_ERROR("EVP_sha256 failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (EVP_Digest(priv_exp, modulus->ulValueLen, d_hash, NULL,
                   md, NULL) <= 0) {
        TRACE_ERROR("EVP_Digest failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    pkey = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, d_hash, sizeof(d_hash));
    if (pkey == NULL) {
        TRACE_ERROR("EVP_PKEY_new_mac_key() failed.\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    mdctx = EVP_MD_CTX_create();
    if (mdctx == NULL) {
        TRACE_ERROR("EVP_MD_CTX_create() failed.\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (EVP_DigestSignInit(mdctx, NULL, md, NULL, pkey) != 1) {
        TRACE_ERROR("EVP_DigestSignInit failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (inlen < modulus->ulValueLen) {
        memset(buf, 0, modulus->ulValueLen - inlen);
        if (EVP_DigestSignUpdate(mdctx, buf, modulus->ulValueLen - inlen)!= 1) {
            TRACE_ERROR("EVP_DigestSignUpdate failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
    }
    if (EVP_DigestSignUpdate(mdctx, in, inlen) != 1) {
        TRACE_ERROR("EVP_DigestSignUpdate failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    md_len = kdklen;
    if (EVP_DigestSignFinal(mdctx, kdk, &md_len) != 1 ||
        md_len != kdklen) {
        TRACE_ERROR("EVP_DigestSignFinal failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    rc = CKR_OK;

out:
    if (buf != NULL) {
        OPENSSL_cleanse(buf, modulus->ulValueLen);
        free(buf);
    }
    if (pkey != NULL)
        EVP_PKEY_free(pkey);
    if (mdctx != NULL)
        EVP_MD_CTX_free(mdctx);

    return rc;
}

CK_RV openssl_specific_rsa_prf(CK_BYTE *out, CK_ULONG outlen,
                               const char *label, CK_ULONG labellen,
                               const CK_BYTE *kdk, CK_ULONG kdklen,
                               uint16_t bitlen)
{
    CK_RV rc;
    CK_ULONG pos;
    uint16_t iter = 0;
    unsigned char be_iter[sizeof(iter)];
    unsigned char be_bitlen[sizeof(bitlen)];
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mdctx = NULL;
    unsigned char hmac_out[SHA256_HASH_SIZE];
    size_t md_len;

    /*
     * The implementation of this function is copied from OpenSSL's function
     * ossl_rsa_prf() in crypto/rsa/rsapk1.c and is slightly modified to fit to
     * the providers environment.
     * Changes include:
     * - Different variable and define names.
     * - Usage of TRACE_ERROR report errors and issue debug messages.
     * - Different return codes.
     * - Use of the EVP API instead of the internal APIs for HMAC operations.
     */

    if (kdklen != SHA256_HASH_SIZE) {
        TRACE_ERROR("invalid kdklen\n");
        return CKR_ARGUMENTS_BAD;
    }
    if (outlen * 8 != bitlen) {
        TRACE_ERROR("invalid outlen\n");
        return CKR_ARGUMENTS_BAD;
    }

    be_bitlen[0] = (bitlen >> 8) & 0xff;
    be_bitlen[1] = bitlen & 0xff;

    pkey = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, kdk, kdklen);
    if (pkey == NULL) {
        TRACE_ERROR("EVP_PKEY_new_mac_key() failed.\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    mdctx = EVP_MD_CTX_create();
    if (mdctx == NULL) {
        TRACE_ERROR("EVP_MD_CTX_create() failed.\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    /*
     * we use hardcoded hash so that migrating between versions that use
     * different hash doesn't provide a Bleichenbacher oracle:
     * if the attacker can see that different versions return different
     * messages for the same ciphertext, they'll know that the message is
     * synthetically generated, which means that the padding check failed
     */
    for (pos = 0; pos < outlen; pos += SHA256_HASH_SIZE, iter++) {
        if (EVP_DigestSignInit(mdctx, NULL, EVP_sha256(), NULL, pkey) != 1) {
            TRACE_ERROR("EVP_DigestSignInit failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        be_iter[0] = (iter >> 8) & 0xff;
        be_iter[1] = iter & 0xff;

        if (EVP_DigestSignUpdate(mdctx, be_iter, sizeof(be_iter)) != 1) {
            TRACE_ERROR("EVP_DigestSignUpdate failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
        if (EVP_DigestSignUpdate(mdctx, (unsigned char *)label, labellen) != 1) {
            TRACE_ERROR("EVP_DigestSignUpdate failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
        if (EVP_DigestSignUpdate(mdctx, be_bitlen, sizeof(be_bitlen)) != 1) {
            TRACE_ERROR("EVP_DigestSignUpdate failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        /*
         * HMAC_Final requires the output buffer to fit the whole MAC
         * value, so we need to use the intermediate buffer for the last
         * unaligned block
         */
        md_len = SHA256_HASH_SIZE;
        if (pos + SHA256_HASH_SIZE > outlen) {
            md_len = sizeof(hmac_out);
            if (EVP_DigestSignFinal(mdctx, hmac_out, &md_len) != 1) {
                TRACE_ERROR("EVP_DigestSignFinal failed\n");
                rc = CKR_FUNCTION_FAILED;
                goto out;
            }
            memcpy(out + pos, hmac_out, outlen - pos);
        } else {
            md_len = outlen - pos;
            if (EVP_DigestSignFinal(mdctx, out + pos, &md_len) != 1) {
                TRACE_ERROR("EVP_DigestSignFinal failed\n");
                rc = CKR_FUNCTION_FAILED;
                goto out;
            }
        }
    }

    rc = CKR_OK;

out:
    if (pkey != NULL)
        EVP_PKEY_free(pkey);
    if (mdctx != NULL)
        EVP_MD_CTX_free(mdctx);

    return rc;
}

#if OPENSSL_VERSION_PREREQ(3, 0)

const char *openssl_get_pqc_oid_name(const struct pqc_oid *oid)
{
    const CK_BYTE *poid = oid->oid;
    ASN1_OBJECT *obj = NULL;
    const char *alg_name;
    EVP_PKEY_CTX *ctx = NULL;
    int nid;

    if (d2i_ASN1_OBJECT(&obj, &poid, oid->oid_len) == NULL)
        return NULL;

    nid = OBJ_obj2nid(obj);
    ASN1_OBJECT_free(obj);

    if (nid == NID_undef)
        return NULL;

    alg_name = OBJ_nid2ln(nid);
    if (alg_name == NULL)
        return NULL;

    /* Try to fetch that algorithm to check if it is really supported */
    ctx = EVP_PKEY_CTX_new_from_name(NULL, alg_name, NULL);
    if (ctx == NULL)
        alg_name = NULL;
    EVP_PKEY_CTX_free(ctx);

    return alg_name;
}

CK_RV openssl_get_key_from_pkey(EVP_PKEY *pkey, const char *param,
                                CK_BYTE **key, size_t *key_len, CK_BBOOL check)
{
    const OSSL_PARAM *params;
    CK_BBOOL found = FALSE;
    int i;

    if (check) {
        params = EVP_PKEY_gettable_params(pkey);
        for (i = 0; params != NULL && params[i].key != NULL; i++) {
            if (strcmp(params[i].key, param) == 0) {
                found = TRUE;
                break;
            }
        }

        if (!found) {
            *key = NULL;
            *key_len = 0;
            return CKR_OK;
        }
    }

    if (EVP_PKEY_get_octet_string_param(pkey, param, NULL, 0, key_len) != 1 ||
        *key_len == OSSL_PARAM_UNMODIFIED) {
        TRACE_ERROR("EVP_PKEY_get_octet_string_param failed for '%s'\n", param);
        return CKR_FUNCTION_FAILED;
    }

    *key = calloc(1, *key_len);
    if (*key == NULL) {
        TRACE_ERROR("Failed to allocate buffer for '%s'\n", param);
        return CKR_HOST_MEMORY;
    }

    if (EVP_PKEY_get_octet_string_param(pkey, param,
                                        *key, *key_len, key_len) != 1) {
        TRACE_ERROR("EVP_PKEY_get_octet_string_param failed for '%s'\n", param);
        return CKR_FUNCTION_FAILED;
    }

    return CKR_OK;
}

CK_RV openssl_specific_pqc_generate_keypair(STDLL_TokData_t *tokdata,
                                            const struct pqc_oid *oid,
                                            CK_MECHANISM *mech,
                                            TEMPLATE *publ_tmpl,
                                            TEMPLATE *priv_tmpl)
{
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    const char *alg_name;
    CK_BYTE *spki = NULL, *pkcs8 = NULL;
    CK_ULONG spki_len = 0, pkcs8_len = 0;
    size_t priv_len = 0, pub_len = 0;
    CK_BYTE *priv_key = NULL, *pub_key = NULL;
    size_t seed_len = 0;
    CK_BYTE *priv_seed = NULL;
    CK_KEY_TYPE keytype;
    CK_OBJECT_CLASS class;
    CK_RV rc = CKR_OK;
    CK_ATTRIBUTE_TYPE seed_attr = (CK_ATTRIBUTE_TYPE)-1;
    const char *seed_param = NULL;

    UNUSED(tokdata);

    rc = pkcs_get_keytype(NULL, 0, mech, &keytype, &class);
    if (rc != CKR_OK) {
        TRACE_ERROR("pkcs_get_keytype failed\n");
        goto out;
    }

    alg_name = openssl_get_pqc_oid_name(oid);
    if (alg_name == NULL) {
        TRACE_ERROR("PQC key form '%lu' not supported by oqsprovider\n",
                    oid->keyform);
        rc = CKR_KEY_SIZE_RANGE;
        goto out;
    }

    /* Generate key via oqsprovider or OpenSSL 3.5 */
    ctx = EVP_PKEY_CTX_new_from_name(NULL, alg_name,
                                     mech->mechanism != CKM_IBM_DILITHIUM &&
                                     mech->mechanism != CKM_IBM_KYBER ?
                                                 "?provider=default" : NULL);
    if (ctx == NULL) {
        TRACE_ERROR("EVP_PKEY_CTX_new_from_name failed for '%s'\n", alg_name);
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (EVP_PKEY_keygen_init(ctx) != 1) {
        TRACE_ERROR("EVP_PKEY_keygen_init failed for '%s'\n", alg_name);
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (EVP_PKEY_generate(ctx, &pkey) != 1) {
        TRACE_ERROR("EVP_PKEY_generate failed for '%s'\n", alg_name);
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    /* Get private and public key */
    rc = openssl_get_key_from_pkey(pkey, OSSL_PKEY_PARAM_PRIV_KEY,
                                   &priv_key, &priv_len, FALSE);
    if (rc != CKR_OK) {
        TRACE_ERROR("get_key_from_pkey failed for priv key\n");
        goto out;
    }

    rc = openssl_get_key_from_pkey(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                   &pub_key, &pub_len, FALSE);
    if (rc != CKR_OK) {
        TRACE_ERROR("get_key_from_pkey failed for pub key\n");
        goto out;
    }

    /* Extract key components */
    rc = pqc_unpack_priv_key(priv_key, priv_len, oid,
                             mech->mechanism, priv_tmpl);
    if (rc != CKR_OK) {
        TRACE_ERROR("pqc_unpack_priv_key failed for priv key\n");
        goto out;
    }

    rc = pqc_unpack_pub_key(pub_key, pub_len, oid,
                            mech->mechanism, publ_tmpl);
    if (rc != CKR_OK) {
        TRACE_ERROR("pqc_unpack_pub_key failed for pub key\n");
        goto out;
    }

    switch (keytype) {
    case CKK_IBM_ML_DSA:
        seed_attr = CKA_IBM_ML_DSA_PRIVATE_SEED;
        seed_param = OSSL_PKEY_PARAM_ML_DSA_SEED;
        break;
    case CKK_IBM_ML_KEM:
        seed_attr = CKA_IBM_ML_KEM_PRIVATE_SEED;
        seed_param = OSSL_PKEY_PARAM_ML_KEM_SEED;
        break;
    case CKK_ML_DSA:
        seed_attr = CKA_SEED;
        seed_param = OSSL_PKEY_PARAM_ML_DSA_SEED;
        break;
    case CKK_ML_KEM:
        seed_attr = CKA_SEED;
        seed_param = OSSL_PKEY_PARAM_ML_KEM_SEED;
        break;
    default:
        seed_attr = (CK_ATTRIBUTE_TYPE)-1;
        seed_param = NULL;
        break;
    }

    /* Get and add private seed, if available */
    if (seed_attr != (CK_ATTRIBUTE_TYPE)-1 && seed_param != NULL) {
        rc = openssl_get_key_from_pkey(pkey, seed_param, &priv_seed, &seed_len, TRUE);
        if (rc != CKR_OK) {
            TRACE_ERROR("get_key_from_pkey failed for priv key seed\n");
            goto out;
        }

        if (priv_seed != NULL) {
            rc = template_build_update_attribute(priv_tmpl, seed_attr,
                                                 priv_seed, seed_len);
            if (rc != CKR_OK) {
                TRACE_ERROR("template_build_update_attribute for "
                            "attr 0x%lx failed rc=0x%lx\n", seed_attr, rc);
                goto out;
            }
        }
    }

    switch (mech->mechanism) {
    case CKM_IBM_DILITHIUM:
    case CKM_IBM_KYBER:
    case CKM_IBM_ML_DSA_KEY_PAIR_GEN:
    case CKM_IBM_ML_KEM_KEY_PAIR_GEN:
        /* Also add public key components to private template */
        rc = pqc_unpack_pub_key(pub_key, pub_len, oid,
                                mech->mechanism, priv_tmpl);
        if (rc != CKR_OK) {
            TRACE_ERROR("pqc_unpack_pub_key failed for pub key\n");
            goto out;
        }
    default:
        /* ML-DSA and ML-KEM have no public key components in priv key */
        break;
    }

    /* Add keyform and mode attributes to public and private template */
    rc = pqc_add_keyform_mode(publ_tmpl, oid, mech->mechanism);
    if (rc != CKR_OK) {
        TRACE_ERROR("pqc_add_keyform_mode failed\n");
        goto out;
    }

    rc = pqc_add_keyform_mode(priv_tmpl, oid, mech->mechanism);
    if (rc != CKR_OK) {
        TRACE_ERROR("pqc_add_keyform_mode failed\n");
        goto out;
    }

    switch (mech->mechanism) {
    case CKM_IBM_DILITHIUM:
    case CKM_IBM_KYBER:
    case CKM_IBM_ML_DSA_KEY_PAIR_GEN:
    case CKM_IBM_ML_KEM_KEY_PAIR_GEN:
        /* Add SPKI as CKA_VALUE to public template */
        rc = pqc_publ_get_spki(publ_tmpl, keytype, FALSE, &spki, &spki_len,
                               FALSE);
        if (rc != CKR_OK) {
            TRACE_ERROR("pqc_publ_get_spki failed\n");
            goto out;
        }

        rc = template_build_update_attribute(publ_tmpl, CKA_VALUE,
                                             spki, spki_len);
        if (rc != CKR_OK) {
            TRACE_ERROR("template_build_update_attribute for CKA_VALUE failed "
                        "rc=0x%lx\n", rc);
            goto out;
        }

        /* Add PKCS#8 encoding of private key to private template */
        rc = pqc_priv_wrap_get_data(priv_tmpl, keytype, FALSE,
                                    &pkcs8, &pkcs8_len);
        if (rc != CKR_OK) {
            TRACE_ERROR("pqc_priv_wrap_get_data failed\n");
            goto out;
        }

        rc = template_build_update_attribute(priv_tmpl, CKA_VALUE,
                                             pkcs8, pkcs8_len);
        if (rc != CKR_OK) {
            TRACE_ERROR("template_build_update_attribute for CKA_VALUE failed "
                        "rc=0x%lx\n", rc);
            goto out;
        }
        break;
    default:
        /* ML-DSA and ML-KEM have raw key components in CKA_VALUE */
        break;
    }

out:
    if (ctx != NULL)
        EVP_PKEY_CTX_free(ctx);
    if (pkey != NULL)
        EVP_PKEY_free(pkey);
    if (priv_key != NULL) {
        OPENSSL_cleanse(priv_key, priv_len);
        free(priv_key);
    }
    if (priv_seed != NULL) {
        OPENSSL_cleanse(priv_seed, seed_len);
        free(priv_seed);
    }
    if (pub_key != NULL)
        free(pub_key);
    if (spki != NULL)
        free(spki);
    if (pkcs8 != NULL) {
        OPENSSL_cleanse(pkcs8, pkcs8_len);
        free(pkcs8);
    }

    return rc;
}

static CK_BBOOL check_settable_fromdata_params(EVP_PKEY_CTX *ctx,
                                               const char *name)
{
    const OSSL_PARAM *settable, *p;

    settable = EVP_PKEY_fromdata_settable(ctx, EVP_PKEY_KEYPAIR);

    for (p = settable; p != NULL && p->key != NULL; p++) {
        if (strcmp(p->key, name) == 0)
            return TRUE;
    }

    return CK_FALSE;
}

CK_RV openssl_make_pqc_key_from_template(TEMPLATE *tmpl,
                                         const struct pqc_oid *oid,
                                         CK_MECHANISM_TYPE mech,
                                         CK_BBOOL private_key,
                                         const char *alg_name,
                                         EVP_PKEY **pkey)
{
    CK_ULONG priv_len = 0, pub_len = 0;
    CK_BYTE *priv_key = NULL, *pub_key = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    CK_ATTRIBUTE_TYPE seed_attr = (CK_ATTRIBUTE_TYPE)-1;
    const char *seed_param = NULL;
    CK_ATTRIBUTE *attr = NULL;
    CK_RV rc;

    switch (mech) {
    case CKM_IBM_ML_DSA:
        seed_attr = CKA_IBM_ML_DSA_PRIVATE_SEED;
        seed_param = OSSL_PKEY_PARAM_ML_DSA_SEED;
        break;
    case CKM_IBM_ML_KEM:
        seed_attr = CKA_IBM_ML_KEM_PRIVATE_SEED;
        seed_param = OSSL_PKEY_PARAM_ML_KEM_SEED;
        break;
    case CKM_ML_DSA:
    case CKM_HASH_ML_DSA:
        seed_attr = CKA_SEED;
        seed_param = OSSL_PKEY_PARAM_ML_DSA_SEED;
        break;
    case CKM_ML_KEM:
        seed_attr = CKA_SEED;
        seed_param = OSSL_PKEY_PARAM_ML_KEM_SEED;
        break;
    default:
        seed_attr = (CK_ATTRIBUTE_TYPE)-1;
        seed_param = NULL;
        break;
    }

    if (private_key) {
        rc = pqc_pack_priv_key(tmpl, oid, mech, NULL, &priv_len);
        if (rc != CKR_OK) {
            TRACE_ERROR("pqc_pack_priv_key failed\n");
            goto out;
        }

        priv_key = calloc(1, priv_len);
        if (priv_key == NULL) {
            TRACE_ERROR("Failed to allocate private key buffer\n");
            rc = CKR_HOST_MEMORY;
            goto out;
        }

        rc = pqc_pack_priv_key(tmpl, oid, mech, priv_key, &priv_len);
        if (rc != CKR_OK) {
            if (rc == CKR_ATTRIBUTE_VALUE_INVALID ||
                rc == CKR_TEMPLATE_INCOMPLETE) {
                free(priv_key);
                priv_key = NULL; /* Indicate no priv key */
            } else {
                TRACE_ERROR("pqc_pack_priv_key failed\n");
                goto out;
            }
        }
    }

    if (mech == CKM_IBM_ML_DSA || mech == CKM_IBM_ML_KEM ||
        !private_key) {
        rc = pqc_pack_pub_key(tmpl, oid, mech, NULL, &pub_len);
        if (rc != CKR_OK) {
            TRACE_ERROR("pqc_pack_pub_key failed\n");
            goto out;
        }

        pub_key = calloc(1, pub_len);
        if (pub_key == NULL) {
            TRACE_ERROR("Failed to allocate public key buffer\n");
            rc = CKR_HOST_MEMORY;
            goto out;
        }

        rc = pqc_pack_pub_key(tmpl, oid, mech, pub_key, &pub_len);
        if (rc != CKR_OK) {
            if (rc == CKR_ATTRIBUTE_VALUE_INVALID ||
                rc == CKR_TEMPLATE_INCOMPLETE) {
                free(pub_key);
                pub_key = NULL; /* Indicate no pub key */
            } else {
                TRACE_ERROR("pqc_pack_pub_key failed\n");
                goto out;
            }
        }
    }

    pctx = EVP_PKEY_CTX_new_from_name(NULL, alg_name,
                                      mech != CKM_IBM_DILITHIUM &&
                                      mech != CKM_IBM_KYBER ?
                                               "?provider=default" : NULL);
    if (pctx == NULL) {
        TRACE_ERROR("EVP_PKEY_CTX_new_from_name failed for '%s'\n", alg_name);
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    bld = OSSL_PARAM_BLD_new();
    if (bld == NULL) {
        TRACE_ERROR("OSSL_PARAM_BLD_new failed\n");
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    if (private_key) {
        if (priv_key != NULL &&
            OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PRIV_KEY,
                                             priv_key, priv_len) != 1) {
            TRACE_ERROR("OSSL_PARAM_BLD_push_octet_string failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        /* Use private seed, if available */
        if (seed_attr != (CK_ATTRIBUTE_TYPE)-1 && seed_param != NULL &&
            template_attribute_find(tmpl, seed_attr, &attr) == TRUE &&
            attr->ulValueLen != 0 && attr->pValue != NULL &&
            check_settable_fromdata_params(pctx, seed_param)) {

            if (OSSL_PARAM_BLD_push_octet_string(bld, seed_param,
                                                 attr->pValue,
                                                 attr->ulValueLen) != 1) {
                TRACE_ERROR("OSSL_PARAM_BLD_push_octet_string failed\n");
                rc = CKR_FUNCTION_FAILED;
                goto out;
            }
        } else if (priv_key == NULL) {
            TRACE_ERROR("No private key available, and private-seed is not "
                        "supported by OpenSSL/OQS-provider\n");
            rc = CKR_KEY_SIZE_RANGE;
            goto out;
        }
    }

    if (pub_key != NULL &&
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY,
                                         pub_key, pub_len) != 1) {
        TRACE_ERROR("OSSL_PARAM_BLD_push_octet_string failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    params = OSSL_PARAM_BLD_to_param(bld);
    if (params == NULL) {
        TRACE_ERROR("OSSL_PARAM_BLD_to_param failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (EVP_PKEY_fromdata_init(pctx) != 1) {
        TRACE_ERROR("EVP_PKEY_fromdata_init failed for '%s'\n", alg_name);
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (EVP_PKEY_fromdata(pctx, pkey, private_key ? EVP_PKEY_KEYPAIR :
                                                    EVP_PKEY_PUBLIC_KEY,
                          params) != 1) {
        TRACE_ERROR("EVP_PKEY_fromdata failed for '%s'\n", alg_name);
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    rc = CKR_OK;

out:
    if (priv_key != NULL) {
        OPENSSL_cleanse(priv_key, priv_len);
        free(priv_key);
    }
    if (pub_key != NULL)
        free(pub_key);
    if (pctx != NULL)
        EVP_PKEY_CTX_free(pctx);
    if (bld != NULL)
        OSSL_PARAM_BLD_free(bld);
    if (params != NULL)
        OSSL_PARAM_free(params);

    return rc;
}

CK_RV openssl_specific_pqc_get_pub_key_from_priv_key(TEMPLATE *priv_tmpl,
                                                     const struct pqc_oid *oid,
                                                     CK_MECHANISM_TYPE mech,
                                                     CK_ATTRIBUTE *pub_value)
{
    const char *alg_name;
    EVP_PKEY *pkey = NULL;
    CK_RV rc;
    size_t pub_value_len;

    alg_name = openssl_get_pqc_oid_name(oid);
    if (alg_name == NULL) {
        TRACE_ERROR("PQC key form is not supported by oqsprovider or "
                    "OpenSSL\n");
        rc = CKR_KEY_SIZE_RANGE;
        goto out;
    }

    rc = openssl_make_pqc_key_from_template(priv_tmpl, oid, mech,
                                            TRUE, alg_name, &pkey);
    if (rc != CKR_OK) {
        TRACE_ERROR("openssl_make_pqc_key_from_template failed.\n");
        goto out;
    }

    rc = openssl_get_key_from_pkey(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                   (CK_BYTE **)&pub_value->pValue,
                                   &pub_value_len,
                                   FALSE);
    if (rc != CKR_OK) {
        TRACE_ERROR("get_key_from_pkey failed for pub key\n");
        goto out;
    }
    pub_value->ulValueLen = pub_value_len;

    pub_value->type = CKA_VALUE;

out:
    if (pkey != NULL)
        EVP_PKEY_free(pkey);
    return rc;
}

#if defined(OSSL_SIGNATURE_PARAM_DETERMINISTIC) || \
    defined(OSSL_SIGNATURE_PARAM_CONTEXT_STRING) || \
    defined(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING) || \
    defined(OSSL_SIGNATURE_PARAM_SIGNATURE)
static CK_BBOOL check_settable_ctx_params(EVP_PKEY_CTX *ctx, const char *name)
{
    const OSSL_PARAM *settable, *p;

    settable = EVP_PKEY_CTX_settable_params(ctx);

    for (p = settable; p != NULL && p->key != NULL; p++) {
        if (strcmp(p->key, name) == 0)
            return TRUE;
    }

    return CK_FALSE;
}
#endif

static CK_RV openssl_specific_ml_dsa_set_params(EVP_PKEY_CTX *ctx,
                                                CK_MECHANISM *mech)
{
    CK_SIGN_ADDITIONAL_CONTEXT *param, tmp_param;
    OSSL_PARAM params[2];
    int deterministic = 0;
    CK_RV rc;

    switch (mech->mechanism) {
    case CKM_IBM_ML_DSA:
        if (mech->pParameter == NULL ||
            mech->ulParameterLen != sizeof(CK_IBM_SIGN_ADDITIONAL_CONTEXT)) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }

        /* Translate IBM mech param to PKCS#11 standard one */
        rc = ml_dsa_translate_sign_mech_param_from_ibm(mech->pParameter,
                                                       &tmp_param);
        if (rc != CKR_OK) {
            TRACE_ERROR("ml_dsa_translate_sign_mech_param_from_ibm failed\n");
            return rc;
        }

        param = &tmp_param;
        break;

    case CKM_ML_DSA:
        if (mech->pParameter == NULL ||
            mech->ulParameterLen != sizeof(CK_SIGN_ADDITIONAL_CONTEXT)) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }

        param = mech->pParameter;
        break;

    case CKM_HASH_ML_DSA:
        if (mech->pParameter == NULL ||
            mech->ulParameterLen != sizeof(CK_HASH_SIGN_ADDITIONAL_CONTEXT)) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }


        /* Translate hash sign param to sign param one */
        rc = ml_dsa_translate_sign_mech_param_from_hash(mech->pParameter,
                                                       &tmp_param, NULL);
        if (rc != CKR_OK) {
            TRACE_ERROR("ml_dsa_translate_sign_mech_param_from_hash failed\n");
            return rc;
        }

        param = &tmp_param;
        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        return CKR_MECHANISM_INVALID;
    }

#ifndef OSSL_SIGNATURE_PARAM_DETERMINISTIC
#ifndef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
    UNUSED(ctx);
    UNUSED(params);
#endif
#endif

    switch (param->hedgeVariant) {
    case CKH_HEDGE_PREFERRED:
    case CKH_HEDGE_REQUIRED:
        deterministic = 0;
        break;
    case CKH_DETERMINISTIC_REQUIRED:
        deterministic = 1;
        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
        return CKR_MECHANISM_PARAM_INVALID;
    }

    if (deterministic) {
#ifdef OSSL_SIGNATURE_PARAM_DETERMINISTIC
        if (!check_settable_ctx_params(ctx,
                                       OSSL_SIGNATURE_PARAM_DETERMINISTIC)) {
            TRACE_ERROR("OpenSSL does not support deterministic ML-DSA "
                        "signatures\n");
            return CKR_MECHANISM_PARAM_INVALID;
        }

        params[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC,
                                             &deterministic);
        params[1] = OSSL_PARAM_construct_end();

        if (EVP_PKEY_CTX_set_params(ctx, params) != 1) {
            TRACE_ERROR("EVP_PKEY_CTX_set_params (deterministic) failed\n");
            return CKR_MECHANISM_PARAM_INVALID;
        }
#else
        TRACE_ERROR("OpenSSL does not support deterministic ML-DSA "
                    "signatures\n");
        return CKR_MECHANISM_PARAM_INVALID;
#endif
    }


    if (param->pContext != NULL && param->ulContextLen != 0) {
#ifdef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
        if (!check_settable_ctx_params(ctx,
                                       OSSL_SIGNATURE_PARAM_CONTEXT_STRING)) {
            TRACE_ERROR("OpenSSL does not support ML-DSA with context\n");
            return CKR_MECHANISM_PARAM_INVALID;
        }

        params[0] = OSSL_PARAM_construct_octet_string(
                                    OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                    param->pContext,
                                    param->ulContextLen);
        params[1] = OSSL_PARAM_construct_end();

        if (EVP_PKEY_CTX_set_params(ctx, params) != 1) {
            TRACE_ERROR("EVP_PKEY_CTX_set_params (context) failed\n");
            return CKR_MECHANISM_PARAM_INVALID;
        }
#else
        TRACE_ERROR("OpenSSL does not support ML-DSA with context\n");
        return CKR_MECHANISM_PARAM_INVALID;
#endif
    }

    return CKR_OK;
}

static CK_RV openssl_specific_ml_dsa_encode_prehashed_msg(
                                        EVP_PKEY_CTX *ctx,
                                        CK_BYTE *in_data, CK_ULONG in_data_len,
                                        CK_MECHANISM_TYPE prehash_mech,
                                        CK_BYTE *context,
                                        CK_ULONG context_len,
                                        CK_BYTE **prehashed_msg,
                                        CK_ULONG *prehashed_msg_len)
{
#ifdef OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING
    CK_RV rc = CKR_OK;
    ASN1_OBJECT *obj = NULL;
    CK_BYTE *oid = NULL, *p;
    int oid_len;
    OSSL_PARAM params[2];
    int encoding = 0;

    if (context_len > 255) {
        TRACE_ERROR("Context length is too large\n");
        rc = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }

    if (!check_settable_ctx_params(ctx,
                                   OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING)) {
        TRACE_ERROR("OpenSSL does not support Prehash-ML-DSA\n");
        rc = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }

    switch (prehash_mech) {
    case CKM_SHA_1:
        obj = OBJ_nid2obj(NID_sha1);
        break;
    case CKM_SHA224:
        obj = OBJ_nid2obj(NID_sha224);
        break;
    case CKM_SHA256:
        obj = OBJ_nid2obj(NID_sha256);
        break;
    case CKM_SHA384:
        obj = OBJ_nid2obj(NID_sha384);
        break;
    case CKM_SHA512:
        obj = OBJ_nid2obj(NID_sha512);
        break;
    case CKM_SHA512_224:
        obj = OBJ_nid2obj(NID_sha512_224);
        break;
    case CKM_SHA512_256:
        obj = OBJ_nid2obj(NID_sha512_256);
        break;
    case CKM_SHA3_224:
        obj = OBJ_nid2obj(NID_sha3_224);
        break;
    case CKM_SHA3_256:
        obj = OBJ_nid2obj(NID_sha3_256);
        break;
    case CKM_SHA3_384:
        obj = OBJ_nid2obj(NID_sha3_384);
        break;
    case CKM_SHA3_512:
        obj = OBJ_nid2obj(NID_sha3_512);
        break;
    case CKM_OCK_SHAKE128:
        obj = OBJ_nid2obj(NID_shake128);
        break;
    case CKM_OCK_SHAKE256:
        obj = OBJ_nid2obj(NID_shake256);
        break;
    default:
        break;
    }

    if (obj == NULL) {
        TRACE_ERROR("Prehash-mechanism not supported\n");
        rc = CKR_MECHANISM_INVALID;
        goto out;
    }

    oid_len = i2d_ASN1_OBJECT(obj, &oid);
    if (oid_len <= 0) {
        TRACE_ERROR("Prehash-mechanism not supported\n");
        rc = CKR_MECHANISM_INVALID;
        goto out;
    }

    params[0] = OSSL_PARAM_construct_int(
                            OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING,
                            &encoding);
    params[1] = OSSL_PARAM_construct_end();

    if (EVP_PKEY_CTX_set_params(ctx, params) != 1) {
        TRACE_ERROR("EVP_PKEY_CTX_set_params (encoding) failed\n");
        rc = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }

    if (in_data_len > ULONG_MAX - (2 + context_len + oid_len)) {
        TRACE_ERROR("The data is too large\n");
        rc = CKR_DATA_LEN_RANGE;
        goto out;
    }

    *prehashed_msg_len = 2 + context_len + oid_len + in_data_len;

    *prehashed_msg = malloc(*prehashed_msg_len);
    if (*prehashed_msg == NULL) {
        TRACE_ERROR("Failed to allocate message buffer\n");
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    /*
     * Encode the prehashed message 'phm' according to FIPS 204 algorithm 4
     * step 23 (HashML-sign) and algorithm 5 step 18 (HashML-verify), i.e.:
     *       0x01 || len(ctx) || ctx || oid || phm
     */
    p = *prehashed_msg;
    *(p++) = 0x01;
    *(p++) = context_len;
    memcpy(p, context, context_len);
    p += context_len;
    memcpy(p, oid, oid_len);
    p += oid_len;
    memcpy(p, in_data, in_data_len);

out:
    if (obj != NULL)
        ASN1_OBJECT_free(obj);
    if (oid != NULL)
        OPENSSL_free(oid);

    return rc;
#else
    UNUSED(ctx);
    UNUSED(in_data);
    UNUSED(in_data_len);
    UNUSED(prehash_mech);
    UNUSED(context);
    UNUSED(context_len);
    UNUSED(prehashed_msg);
    UNUSED(prehashed_msg_len);

    TRACE_ERROR("OpenSSL does not support Prehash-ML-DSA\n");
    return CKR_MECHANISM_INVALID;
#endif
}

static void openssl_specific_pqc_ctx_free(STDLL_TokData_t *tokdata,
                                          SESSION *sess,
                                          CK_BYTE *context,
                                          CK_ULONG context_len)
{
    UNUSED(tokdata);
    UNUSED(sess);
    UNUSED(context_len);

    EVP_PKEY_CTX_free((EVP_PKEY_CTX *)context);
}

CK_RV openssl_specific_pqc_sign(STDLL_TokData_t *tokdata,
                                SESSION *sess,
                                CK_BBOOL length_only,
                                const struct pqc_oid *oid,
                                CK_MECHANISM *mech,
                                CK_BYTE *in_data,
                                CK_ULONG in_data_len,
                                CK_BYTE *signature,
                                CK_ULONG *signature_len,
                                OBJECT *key_obj,
                                CK_BBOOL final_part)
{
    struct openssl_ex_data *ex_data = NULL;
#ifdef EVP_PKEY_OP_SIGNMSG
    EVP_SIGNATURE *alg = NULL;
#endif
    EVP_PKEY *pkey = NULL;
    CK_RV rc = CKR_OK;
    EVP_PKEY_CTX *ctx = NULL;
    const char *alg_name;
    size_t siglen = 0;
    CK_HASH_SIGN_ADDITIONAL_CONTEXT *hash_sign_context;
    CK_BYTE *prehashed_msg = NULL;
    CK_ULONG prehashed_msg_len = 0;
    CK_BBOOL single_part = FALSE;

    UNUSED(tokdata);

    if (mech->mechanism == CKM_HASH_ML_DSA && !final_part) {
        /* CKM_HASH_ML_DSA does not support multipart */
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        return CKR_MECHANISM_INVALID;
    }

    if (mech->mechanism == CKM_HASH_ML_DSA ||
        sess->sign_ctx.context == NULL) {
        alg_name = openssl_get_pqc_oid_name(oid);
        if (alg_name == NULL) {
            TRACE_ERROR("PQC key form is not supported by oqsprovider or "
                        "OpenSSL\n");
            return CKR_KEY_SIZE_RANGE;
        }

        rc = openssl_get_ex_data(key_obj, (void **)&ex_data,
                                 sizeof(struct openssl_ex_data),
                                 openssl_need_wr_lock, NULL);
        if (rc != CKR_OK)
            return rc;

        if (ex_data->pkey == NULL) {
            rc = openssl_make_pqc_key_from_template(key_obj->template,
                                                    oid, mech->mechanism,
                                                    TRUE, alg_name,
                                                    &ex_data->pkey);
            if (rc != CKR_OK)
                goto out;
        }

        pkey = ex_data->pkey;
        if (EVP_PKEY_up_ref(pkey) != 1) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        ctx = EVP_PKEY_CTX_new(pkey, NULL);
        if (ctx == NULL) {
            TRACE_ERROR("EVP_PKEY_CTX_new failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        ERR_set_mark();
        if (EVP_PKEY_sign_init(ctx) <= 0) {
#ifdef EVP_PKEY_OP_SIGNMSG
            /*
             * OpenSSL 3.5 supports ML-DSA sign only with the sign-message API
             */
            ERR_pop_to_mark();

            alg = EVP_SIGNATURE_fetch(NULL, alg_name, NULL);
            if (alg == NULL) {
                TRACE_ERROR("EVP_SIGNATURE_fetch failed for %s\n", alg_name);
                rc = CKR_FUNCTION_FAILED;
                goto out;
            }

            if (EVP_PKEY_sign_message_init(ctx, alg, NULL) <= 0) {
                TRACE_ERROR("EVP_PKEY_sign_message_init and EVP_PKEY_sign_init "
                            "have both failed\n");
                rc = CKR_FUNCTION_FAILED;
                goto out;
            }
#else
            TRACE_ERROR("EVP_PKEY_sign_init failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
#endif
        }

        if (mech->pParameter != NULL && mech->ulParameterLen > 0) {
            rc = openssl_specific_ml_dsa_set_params(ctx, mech);
            if (rc != CKR_OK) {
                TRACE_ERROR("openssl_specific_ml_dsa_set_params failed\n");
                goto out;
            }
        }

        single_part = final_part;

        if (!single_part) {
            sess->sign_ctx.context = (CK_BYTE*)ctx;
            sess->sign_ctx.context_free_func = openssl_specific_pqc_ctx_free;
            sess->sign_ctx.state_unsaveable = TRUE;
        }
    } else {
        ctx = (EVP_PKEY_CTX*)sess->sign_ctx.context;
    }

    if (!final_part) {
#ifdef EVP_PKEY_OP_SIGNMSG
        if (in_data_len > 0 &&
            EVP_PKEY_sign_message_update(ctx, in_data, in_data_len) <= 0) {
#ifdef EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED
            if (ERR_GET_REASON(ERR_get_error()) ==
                                    EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED) {
                rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
                TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
            } else {
                rc = CKR_FUNCTION_FAILED;
                TRACE_ERROR("EVP_PKEY_sign_message_update failed\n");
            }
#else
            rc = CKR_FUNCTION_FAILED;
            TRACE_ERROR("EVP_PKEY_sign_message_update failed\n");
#endif
            goto out;
        }

        rc = CKR_OK;
        goto out;
#else
        rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        goto out;
#endif
    }

    /* Prehash-mode is only supported with CKM_HASH_ML_DSA */
    if (mech->mechanism == CKM_HASH_ML_DSA) {
        if (mech->pParameter == NULL ||
            mech->ulParameterLen != sizeof(CK_HASH_SIGN_ADDITIONAL_CONTEXT)) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }
        hash_sign_context = mech->pParameter;

        rc = openssl_specific_ml_dsa_encode_prehashed_msg(
                                    ctx, in_data, in_data_len,
                                    hash_sign_context->hash,
                                    hash_sign_context->pContext,
                                    hash_sign_context->ulContextLen,
                                    &prehashed_msg, &prehashed_msg_len);
        if (rc != CKR_OK) {
            TRACE_ERROR("openssl_specific_ml_dsa_encode_prehashed_msg "
                        "failed\n");
            goto out;
        }

        in_data = prehashed_msg;
        in_data_len = prehashed_msg_len;
    }

    if (length_only) {
        if (single_part) {
            if (EVP_PKEY_sign(ctx, NULL, &siglen, in_data, in_data_len) <= 0) {
                TRACE_ERROR("EVP_PKEY_sign failed\n");
                rc = CKR_FUNCTION_FAILED;
                goto out;
            }
        } else {
#ifdef EVP_PKEY_OP_SIGNMSG
            if (in_data_len > 0 &&
                EVP_PKEY_sign_message_update(ctx, in_data, in_data_len) <= 0) {
#ifdef EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED
                if (ERR_GET_REASON(ERR_get_error()) ==
                                        EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED) {
                    rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
                    TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
                } else {
                    rc = CKR_FUNCTION_FAILED;
                    TRACE_ERROR("EVP_PKEY_sign_message_update failed\n");
                }
#else
                rc = CKR_FUNCTION_FAILED;
                TRACE_ERROR("EVP_PKEY_sign_message_update failed\n");
#endif
                goto out;
            }
            if (EVP_PKEY_sign_message_final(ctx, NULL, &siglen) <= 0) {
#ifdef EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED
                if (ERR_GET_REASON(ERR_get_error()) ==
                                    EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED) {
                    TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
                    rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
                } else {
                    TRACE_ERROR("EVP_PKEY_sign_message_final failed\n");
                    rc = CKR_FUNCTION_FAILED;
                }
#else
                TRACE_ERROR("EVP_PKEY_sign_message_final failed\n");
                rc = CKR_FUNCTION_FAILED;
#endif
                goto out;
            }
#else
            rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
            goto out;
#endif
        }

        *signature_len = siglen;
        goto out;
    }

    /*
     * Check the signature buffer size first. A buffer that is too small must
     * result in CKR_BUFFER_TOO_SMALL and must not terminate a multi-part
     * operation.
     */
    if (single_part) {
        if (EVP_PKEY_sign(ctx, NULL, &siglen, in_data, in_data_len) <= 0) {
            TRACE_ERROR("EVP_PKEY_sign failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
    } else {
#ifdef EVP_PKEY_OP_SIGNMSG
        if (EVP_PKEY_sign_message_final(ctx, NULL, &siglen) <= 0) {
            TRACE_ERROR("EVP_PKEY_sign_message_final failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
#else
        rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        goto out;
#endif
    }
    if (*signature_len < siglen) {
        *signature_len = siglen;
        TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
        rc = CKR_BUFFER_TOO_SMALL;
        goto out;
    }

    siglen = *signature_len;
    if (single_part) {
        if (EVP_PKEY_sign(ctx, signature, &siglen, in_data, in_data_len) <= 0) {
            TRACE_ERROR("EVP_PKEY_sign failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
    } else {
#ifdef EVP_PKEY_OP_SIGNMSG
        if (EVP_PKEY_sign_message_final(ctx, signature, &siglen) <= 0) {
#ifdef EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED
            if (ERR_GET_REASON(ERR_get_error()) ==
                                EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED) {
                TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
                rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
            } else {
                TRACE_ERROR("EVP_PKEY_sign_message_final failed\n");
                rc = CKR_FUNCTION_FAILED;
            }
#else
            TRACE_ERROR("EVP_PKEY_sign_message_final failed\n");
            rc = CKR_FUNCTION_FAILED;
#endif
        }
#else
        rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        goto out;
#endif
    }

    *signature_len = siglen;

out:
    if (prehashed_msg != NULL)
        free(prehashed_msg);
    if (pkey != NULL)
        EVP_PKEY_free(pkey);
    if (ctx != NULL && sess->sign_ctx.context != (CK_BYTE *)ctx) {
        EVP_PKEY_CTX_free(ctx);
    } else if (final_part && ctx != NULL &&
               (single_part || (!length_only && rc != CKR_BUFFER_TOO_SMALL))) {
        EVP_PKEY_CTX_free(ctx);
        if (!single_part) {
            sess->sign_ctx.context = NULL;
            sess->sign_ctx.context_free_func = 0;
        }
    }
#ifdef EVP_PKEY_OP_SIGNMSG
    if (alg != NULL)
        EVP_SIGNATURE_free(alg);
#endif
    if (ex_data != NULL)
        object_ex_data_unlock(key_obj);

    return rc;
}

CK_RV openssl_specific_pqc_verify(STDLL_TokData_t *tokdata,
                                  SESSION *sess,
                                  const struct pqc_oid *oid,
                                  CK_MECHANISM *mech,
                                  CK_BYTE *in_data,
                                  CK_ULONG in_data_len,
                                  CK_BYTE *signature,
                                  CK_ULONG signature_len,
                                  OBJECT *key_obj,
                                  CK_BBOOL final_part)
{
    struct openssl_ex_data *ex_data = NULL;
#ifdef EVP_PKEY_OP_VERIFYMSG
    EVP_SIGNATURE *alg = NULL;
#endif
    EVP_PKEY *pkey = NULL;
    CK_RV rc = CKR_OK;
    EVP_PKEY_CTX *ctx = NULL;
    const char *alg_name;
    size_t siglen;
    CK_HASH_SIGN_ADDITIONAL_CONTEXT *hash_verify_context;
    CK_BYTE *prehashed_msg = NULL;
    CK_ULONG prehashed_msg_len = 0;
    CK_BBOOL single_part = FALSE;

    UNUSED(tokdata);

    if (mech->mechanism == CKM_HASH_ML_DSA && !final_part) {
        /* CKM_HASH_ML_DSA does not support multipart */
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        return CKR_MECHANISM_INVALID;
    }

    if (mech->mechanism == CKM_HASH_ML_DSA ||
        sess->verify_ctx.context == NULL) {
        alg_name = openssl_get_pqc_oid_name(oid);
        if (alg_name == NULL) {
            TRACE_ERROR("PQC key form is not supported by oqsprovider or "
                        "OpenSSL\n");
            return CKR_KEY_SIZE_RANGE;
        }

        rc = openssl_get_ex_data(key_obj, (void **)&ex_data,
                                 sizeof(struct openssl_ex_data),
                                 openssl_need_wr_lock, NULL);
        if (rc != CKR_OK)
            return rc;

        if (ex_data->pkey == NULL) {
            rc = openssl_make_pqc_key_from_template(key_obj->template,
                                                    oid, mech->mechanism,
                                                    FALSE, alg_name,
                                                    &ex_data->pkey);
            if (rc != CKR_OK)
                goto out;
        }

        pkey = ex_data->pkey;
        if (EVP_PKEY_up_ref(pkey) != 1) {
            TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        ctx = EVP_PKEY_CTX_new(pkey, NULL);
        if (ctx == NULL) {
            TRACE_ERROR("EVP_PKEY_CTX_new failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        ERR_set_mark();
        if (EVP_PKEY_verify_init(ctx) <= 0) {
#ifdef EVP_PKEY_OP_VERIFYMSG
            /*
             * OpenSSL 3.5 supports ML-DSA verify only with the verify-message
             * API
             */
            ERR_pop_to_mark();

            alg = EVP_SIGNATURE_fetch(NULL, alg_name, NULL);
            if (alg == NULL) {
                TRACE_ERROR("EVP_SIGNATURE_fetch failed for %s\n", alg_name);
                rc = CKR_FUNCTION_FAILED;
                goto out;
            }

            if (EVP_PKEY_verify_message_init(ctx, alg, NULL) <= 0) {
                TRACE_ERROR("EVP_PKEY_verify_message_init and "
                            "EVP_PKEY_verify_init have both failed\n");
                rc = CKR_FUNCTION_FAILED;
                goto out;
            }
#else
            TRACE_ERROR("EVP_PKEY_verify_init failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
#endif
        }

        if (mech->pParameter != NULL && mech->ulParameterLen > 0) {
            rc = openssl_specific_ml_dsa_set_params(ctx, mech);
            if (rc != CKR_OK) {
                TRACE_ERROR("openssl_specific_ml_dsa_set_params failed\n");
                goto out;
            }
        }

        single_part = final_part;

        if (!single_part) {
            sess->verify_ctx.context = (CK_BYTE*)ctx;
            sess->verify_ctx.context_free_func = openssl_specific_pqc_ctx_free;
            sess->verify_ctx.state_unsaveable = TRUE;
        }
    } else {
        ctx = (EVP_PKEY_CTX*)sess->verify_ctx.context;
    }

    if (!final_part) {
#ifdef EVP_PKEY_OP_VERIFYMSG
        if (in_data_len > 0 &&
            EVP_PKEY_verify_message_update(ctx, in_data, in_data_len) <= 0) {
#ifdef EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED
            if (ERR_GET_REASON(ERR_get_error()) ==
                                EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED) {
                rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
                TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
            } else {
                rc = CKR_FUNCTION_FAILED;
                TRACE_ERROR("EVP_PKEY_verify_message_update failed\n");
            }
#else
            rc = CKR_FUNCTION_FAILED;
            TRACE_ERROR("EVP_PKEY_verify_message_update failed\n");
#endif
            goto out;
        }

        rc = CKR_OK;
        goto out;
#else
        rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        goto out;
#endif
    }

    /* Prehash-mode is only supported with CKM_HASH_ML_DSA */
    if (mech->mechanism == CKM_HASH_ML_DSA) {
        if (mech->pParameter == NULL ||
            mech->ulParameterLen != sizeof(CK_HASH_SIGN_ADDITIONAL_CONTEXT)) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }
        hash_verify_context = mech->pParameter;

        rc = openssl_specific_ml_dsa_encode_prehashed_msg(
                                    ctx, in_data, in_data_len,
                                    hash_verify_context->hash,
                                    hash_verify_context->pContext,
                                    hash_verify_context->ulContextLen,
                                    &prehashed_msg, &prehashed_msg_len);

        if (rc != CKR_OK) {
            TRACE_ERROR("openssl_specific_ml_dsa_encode_prehashed_msg failed\n");
            goto out;
        }

        in_data = prehashed_msg;
        in_data_len = prehashed_msg_len;
    }

    siglen = signature_len;
    if (single_part) {
        rc = EVP_PKEY_verify(ctx, signature, siglen, in_data, in_data_len);
    } else {
#ifdef EVP_PKEY_OP_VERIFYMSG
        if (in_data_len > 0 &&
            EVP_PKEY_verify_message_update(ctx, in_data, in_data_len) <= 0) {
#ifdef EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED
            if (ERR_GET_REASON(ERR_get_error()) ==
                                    EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED) {
                rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
                TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
            } else {
                rc = CKR_FUNCTION_FAILED;
                TRACE_ERROR("EVP_PKEY_verify_message_update failed\n");
            }
#else
            rc = CKR_FUNCTION_FAILED;
            TRACE_ERROR("EVP_PKEY_verify_message_update failed\n");
#endif
            goto out;
        }

        if (!check_settable_ctx_params(ctx, OSSL_SIGNATURE_PARAM_SIGNATURE)) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
            rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
            goto out;
        }

        if (EVP_PKEY_CTX_set_signature(ctx, signature, siglen) != 1) {
            TRACE_ERROR("EVP_PKEY_CTX_set_signature failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        rc = EVP_PKEY_verify_message_final(ctx);
#else
        rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        goto out;
#endif
    }
    switch (rc) {
    case 0:
        rc = CKR_SIGNATURE_INVALID;
        break;
    case 1:
        rc = CKR_OK;
        break;
    default:
#ifdef EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED
        if (ERR_GET_REASON(ERR_get_error()) ==
                            EVP_R_PROVIDER_SIGNATURE_NOT_SUPPORTED) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
            rc = CKR_MECHANISM_INVALID; /* Multi-part not supported */
        } else {
            TRACE_ERROR("EVP_PKEY_verify[_message_final] failed\n");
            rc = CKR_FUNCTION_FAILED;
        }
#else
        TRACE_ERROR("EVP_PKEY_verify failed\n");
        rc = CKR_FUNCTION_FAILED;
#endif
        break;
    }

out:
    if (prehashed_msg != NULL)
        free(prehashed_msg);
    if (pkey != NULL)
        EVP_PKEY_free(pkey);
    if (ctx != NULL && sess->verify_ctx.context != (CK_BYTE *)ctx) {
        EVP_PKEY_CTX_free(ctx);
    } else if (final_part && ctx != NULL) {
        EVP_PKEY_CTX_free(ctx);
        if (!single_part) {
            sess->verify_ctx.context = NULL;
            sess->verify_ctx.context_free_func = 0;
        }
    }
#ifdef EVP_PKEY_OP_VERIFYMSG
    if (alg != NULL)
        EVP_SIGNATURE_free(alg);
#endif
    if (ex_data != NULL)
        object_ex_data_unlock(key_obj);

    return rc;
}

static CK_RV openssl_specific_pqc_perform_kem(const struct pqc_oid *oid,
                                              CK_MECHANISM *mech,
                                              OBJECT *base_key_object,
                                              CK_OBJECT_CLASS base_key_class,
                                              CK_BBOOL encapsulate,
                                              CK_BYTE *pCipher,
                                              CK_ULONG *ulCipherLen,
                                              CK_BYTE **pSecret,
                                              CK_ULONG *ulSecretLen)
{
    struct openssl_ex_data *ex_data = NULL;
    EVP_PKEY *pkey = NULL;
    CK_RV rc = CKR_OK;
    EVP_PKEY_CTX *ctx = NULL;
    const char *alg_name;
    size_t cipher_len, secret_len = 0;

    *pSecret = NULL;

    alg_name = openssl_get_pqc_oid_name(oid);
    if (alg_name == NULL) {
        TRACE_ERROR("PQC key form is not supported by oqsprovider or "
                    "OpenSSL\n");
        return CKR_KEY_SIZE_RANGE;
    }

    rc = openssl_get_ex_data(base_key_object, (void **)&ex_data,
                             sizeof(struct openssl_ex_data),
                             openssl_need_wr_lock, NULL);
    if (rc != CKR_OK)
        return rc;

    if (ex_data->pkey == NULL) {
        rc = openssl_make_pqc_key_from_template(base_key_object->template,
                                                oid, mech->mechanism,
                                                !encapsulate, alg_name,
                                                &ex_data->pkey);
        if (rc != CKR_OK)
            goto out;
    }

    pkey = ex_data->pkey;
    if (EVP_PKEY_up_ref(pkey) != 1) {
        TRACE_ERROR("%s\n", ock_err(ERR_FUNCTION_FAILED));
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (ctx == NULL) {
        TRACE_ERROR("EVP_PKEY_CTX_new failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto out;
    }

    if (encapsulate) {
        if (base_key_class != CKO_PUBLIC_KEY) {
            TRACE_ERROR("%s\n", ock_err(ERR_KEY_TYPE_INCONSISTENT));
            rc = CKR_KEY_TYPE_INCONSISTENT;
            goto out;
        }

        if (EVP_PKEY_encapsulate_init(ctx, NULL) != 1) {
            TRACE_ERROR("EVP_PKEY_encapsulate_init failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        /* size query */
        if (EVP_PKEY_encapsulate(ctx, NULL, &cipher_len,
                                 NULL, &secret_len) <= 0) {
            TRACE_ERROR("EVP_PKEY_encapsulate (size query) failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        if (*ulCipherLen < cipher_len || pCipher == NULL) {
            *ulCipherLen = cipher_len;
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            rc = CKR_BUFFER_TOO_SMALL;
            goto out;
        }

        *pSecret = calloc(secret_len, 1);
        if (*pSecret == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rc = CKR_HOST_MEMORY;
            goto out;
        }

        /* Do the encapsulate */
        cipher_len = *ulCipherLen;
        if (EVP_PKEY_encapsulate(ctx, pCipher, &cipher_len,
                                 *pSecret, &secret_len) <= 0) {
            TRACE_ERROR("EVP_PKEY_encapsulate failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        *ulCipherLen = cipher_len;
        *ulSecretLen = secret_len;
    } else {
        if (base_key_class != CKO_PRIVATE_KEY) {
            TRACE_ERROR("%s\n", ock_err(ERR_KEY_TYPE_INCONSISTENT));
            rc = CKR_KEY_TYPE_INCONSISTENT;
            goto out;
        }

        if (EVP_PKEY_decapsulate_init(ctx, NULL) != 1) {
            TRACE_ERROR("EVP_PKEY_decapsulate_init failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        /* Size query */
        if (EVP_PKEY_decapsulate(ctx, NULL, &secret_len,
                                 pCipher, *ulCipherLen) <= 0) {
            TRACE_ERROR("EVP_PKEY_decapsulate (size query) failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        *pSecret = calloc(secret_len, 1);
        if (*pSecret == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rc = CKR_HOST_MEMORY;
            goto out;
        }

        /* Do the decapsulate */
        if (EVP_PKEY_decapsulate(ctx, *pSecret, &secret_len,
                                 pCipher, *ulCipherLen) <= 0) {
            TRACE_ERROR("EVP_PKEY_decapsulate failed\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }

        *ulSecretLen = secret_len;
    }

out:
    if (pkey != NULL)
        EVP_PKEY_free(pkey);
    if (ctx != NULL)
        EVP_PKEY_CTX_free(ctx);
    if (rc != CKR_OK && *pSecret != NULL) {
        OPENSSL_cleanse(*pSecret, secret_len);
        free(*pSecret);
        *pSecret = NULL;
        *ulSecretLen = 0;
    }
    object_ex_data_unlock(base_key_object);

    return rc;
}

static CK_RV openssl_specific_pqc_kem(STDLL_TokData_t *tokdata, SESSION *sess,
                                      const struct pqc_oid *oid,
                                      CK_MECHANISM *mech,
                                      OBJECT *base_key_object,
                                      CK_OBJECT_CLASS base_key_class,
                                      CK_KEY_TYPE base_key_type,
                                      OBJECT *derived_key_object,
                                      CK_KEY_TYPE derived_key_type,
                                      CK_ULONG derived_keylen)
{
    CK_RV rc = CKR_OK;
    CK_IBM_ML_KEM_PARAMS *kem_params = NULL;
    CK_BBOOL encapsulate = TRUE;
    CK_ULONG kdf_type = CKD_NULL;
    CK_OBJECT_HANDLE hybrid_secret_handle = CK_INVALID_HANDLE;
    CK_BYTE *shared_data = NULL;
    CK_ULONG shared_data_len = 0;
    CK_BBOOL prepend = FALSE;
    OBJECT *hybrid_key_object = NULL;
    CK_OBJECT_CLASS hybrid_key_class;
    CK_KEY_TYPE hybrid_key_type;
    CK_ATTRIBUTE *hybrid_key_value = NULL;
    CK_MECHANISM_TYPE digest_mech;
    CK_ULONG kdf_digest_len;
    CK_ULONG secret_len = 0;
    CK_BYTE *secret = NULL;
    CK_BYTE *hybrid_secret = NULL;
    CK_ULONG hybrid_secret_len;
    CK_BYTE *value = NULL;
    CK_ULONG value_len;
    CK_BBOOL value_allocated = FALSE, use_as_data = FALSE;

    switch (mech->mechanism) {
    case CKM_IBM_KYBER:
        if (base_key_type != CKK_IBM_PQC_KYBER) {
            TRACE_ERROR("%s\n", ock_err(ERR_KEY_TYPE_INCONSISTENT));
            rc = CKR_KEY_TYPE_INCONSISTENT;
            goto out;
        }
        break;
    case CKM_IBM_ML_KEM:
        if (base_key_type != CKK_IBM_ML_KEM) {
            TRACE_ERROR("%s\n", ock_err(ERR_KEY_TYPE_INCONSISTENT));
            rc = CKR_KEY_TYPE_INCONSISTENT;
            goto out;
        }
        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
        goto out;
    }

    switch (mech->mechanism) {
    case CKM_IBM_KYBER:
    case CKM_IBM_ML_KEM:
        if (mech->pParameter == NULL ||
            mech->ulParameterLen != sizeof(CK_IBM_ML_KEM_PARAMS)) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }
        kem_params = mech->pParameter;

        if (kem_params->ulVersion != CK_IBM_ML_KEM_VERSION) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }

        switch (kem_params->mode) {
        case CK_IBM_ML_KEM_ENCAPSULATE:
            encapsulate = TRUE;

            /* pCipher/ulCipherLen is output on encapsulate */
            if (kem_params->ulCipherLen > 0 && kem_params->pCipher == NULL) {
                TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
                rc = CKR_MECHANISM_PARAM_INVALID;
                goto out;
            }
            break;
        case CK_IBM_ML_KEM_DECAPSULATE:
            encapsulate = FALSE;

            /* pCipher/ulCipherLen is input on decapsulate */
            if (kem_params->pCipher == NULL || kem_params->ulCipherLen == 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
                rc = CKR_MECHANISM_PARAM_INVALID;
                goto out;
            }
            break;
        default:
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }

        if (kem_params->ulSharedDataLen > 0 &&
            kem_params->pSharedData == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }

        kdf_type = kem_params->kdf;
        hybrid_secret_handle = kem_params->hSecret;
        shared_data = kem_params->pSharedData;
        shared_data_len = kem_params->ulSharedDataLen;
        prepend = kem_params->bPrepend;
        break;

    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
        goto out;
    }

    if (hybrid_secret_handle != CK_INVALID_HANDLE) {
        rc = object_mgr_find_in_map1(tokdata, hybrid_secret_handle,
                                     &hybrid_key_object, READ_LOCK);
        if (rc != CKR_OK) {
            TRACE_ERROR("Failed to acquire hybrid key from handle.\n");
            if (rc == CKR_OBJECT_HANDLE_INVALID)
                rc = CKR_KEY_HANDLE_INVALID;
            goto out;
        }

        if (!template_get_class(hybrid_key_object->template, &hybrid_key_class,
                                &hybrid_key_type)) {
            TRACE_ERROR("Could not find CKA_CLASS in the hybrid key\n");
            rc = CKR_TEMPLATE_INCOMPLETE;
            goto out;
        }

        if (hybrid_key_class != CKO_SECRET_KEY) {
            TRACE_ERROR("%s\n", ock_err(ERR_KEY_TYPE_INCONSISTENT));
            rc = CKR_KEY_TYPE_INCONSISTENT;
            goto out;
        }

        rc = template_attribute_get_bool(hybrid_key_object->template,
                                         CKA_IBM_USE_AS_DATA, &use_as_data);
        if (rc != CKR_OK || use_as_data == FALSE) {
            TRACE_ERROR("hybrid key does not have "
                        "CKA_IBM_USE_AS_DATA=TRUE\n");
            rc = CKR_ACTION_PROHIBITED;
            goto out;
        }

        rc = template_attribute_get_non_empty(hybrid_key_object->template,
                                              CKA_VALUE, &hybrid_key_value);
        if (rc != CKR_OK) {
            TRACE_ERROR("Could not find CKA_VALUE in the hybrid key\n");
            goto out;
        }
    }

    rc = openssl_specific_pqc_perform_kem(oid, mech, base_key_object,
                                          base_key_class, encapsulate,
                                          kem_params->pCipher,
                                          &kem_params->ulCipherLen,
                                          &secret, &secret_len);
    if (rc != CKR_OK) {
        TRACE_ERROR("openssl_specific_pqc_perform_kem failed\n");
        goto out;
    }

    if (hybrid_key_value != NULL) {
        hybrid_secret_len = secret_len + hybrid_key_value->ulValueLen;
        hybrid_secret = malloc(hybrid_secret_len);
        if (hybrid_secret == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rc = CKR_HOST_MEMORY;
            goto out;
        }

        if (prepend) {
            /* prepend KEM key material to hybrid secret */
            memcpy(hybrid_secret, secret, secret_len);
            memcpy(hybrid_secret + secret_len, hybrid_key_value->pValue,
                   hybrid_key_value->ulValueLen);
        } else {
            /* append KEM key material to hybrid secret */
            memcpy(hybrid_secret, hybrid_key_value->pValue,
                   hybrid_key_value->ulValueLen);
            memcpy(hybrid_secret + hybrid_key_value->ulValueLen, secret,
                   secret_len);
        }

        OPENSSL_cleanse(secret, secret_len);
        free(secret);
        secret = hybrid_secret;
        secret_len = hybrid_secret_len;
    }

    switch (kdf_type) {
    case CKD_NULL:
    case CKD_IBM_HYBRID_NULL:
        value = secret;
        value_len = secret_len;
        if (value_len > derived_keylen) {
            value_len = derived_keylen;
        } else if (value_len < derived_keylen) {
            TRACE_ERROR("%s\n", ock_err(ERR_TEMPLATE_INCONSISTENT));
            rc = CKR_TEMPLATE_INCONSISTENT;
            goto out;
        }
        break;

    case CKD_SHA1_KDF:
    case CKD_SHA224_KDF:
    case CKD_SHA256_KDF:
    case CKD_SHA384_KDF:
    case CKD_SHA512_KDF:
    case CKD_SHA3_224_KDF:
    case CKD_SHA3_256_KDF:
    case CKD_SHA3_384_KDF:
    case CKD_SHA3_512_KDF:
    case CKD_IBM_HYBRID_SHA1_KDF:
    case CKD_IBM_HYBRID_SHA224_KDF:
    case CKD_IBM_HYBRID_SHA256_KDF:
    case CKD_IBM_HYBRID_SHA384_KDF:
    case CKD_IBM_HYBRID_SHA512_KDF:
        rc = digest_from_kdf(kdf_type, &digest_mech);
        if (rc != CKR_OK) {
            TRACE_ERROR("Cannot determine mech from kdf.\n");
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }

        rc = get_sha_size(digest_mech, &kdf_digest_len);
        if (rc != CKR_OK) {
            TRACE_ERROR("Cannot determine SHA digest size.\n");
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }

        value_len = derived_keylen;

        if (value_len > ULONG_MAX - kdf_digest_len) {
            TRACE_ERROR("%s\n", ock_err(ERR_KEY_SIZE_RANGE));
            rc = CKR_KEY_SIZE_RANGE;
            goto out;
        }

        /* ckm_kdf_X9_63() needs a buffer of multiple of kdf digest length */
        derived_keylen = ((value_len / kdf_digest_len) + 1) * kdf_digest_len;
        value = malloc(derived_keylen);
        if (value == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rc = CKR_HOST_MEMORY;
            goto out;
        }
        value_allocated = TRUE;

        rc = ckm_kdf_X9_63(tokdata, sess, kdf_type, kdf_digest_len,
                           secret, secret_len, shared_data, shared_data_len,
                           value, derived_keylen);
        if (rc != CKR_OK) {
            TRACE_ERROR("ckm_kdf_X9_63 failed\n");
            goto out;
        }
        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
        rc = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }

    /* Update derived key value in target object */
    rc = template_build_update_attribute(derived_key_object->template,
                                         CKA_VALUE, value, value_len);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_build_update_attribute failed for CKA_VALUE, "
                    "rc=0x%lx.\n", rc);
        goto out;
    }

    switch (derived_key_type) {
    case CKK_GENERIC_SECRET:
    case CKK_AES:
    case CKK_AES_XTS:
        /* Supply CKA_VALUE_LEN since this is required for those key types */
        rc = template_build_update_attribute(derived_key_object->template,
                                             CKA_VALUE_LEN,
                                             (CK_BYTE*)&value_len,
                                             sizeof(value_len));
        if (rc != CKR_OK) {
            TRACE_ERROR("template_build_update_attribute failed for "
                        "CKA_VALUE_LEN, rc=0x%lx.\n", rc);
            goto out;
        }
        break;
    case CKK_DES:
        if (des_check_weak_key(value)) {
            TRACE_ERROR("Derived key is a weak DES key\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
        break;
    default:
        break;
    }

out:
    if (secret != NULL) {
        OPENSSL_cleanse(secret, secret_len);
        free(secret);
    }
    if (value != NULL && value_allocated) {
        OPENSSL_cleanse(value, derived_keylen);
        free(value);
    }
    if (hybrid_key_object != NULL) {
        object_put(tokdata, hybrid_key_object, TRUE);
        hybrid_key_object = NULL;
    }

    return rc;
}

static CK_RV openssl_specific_pqc_kem_with_ecdh(STDLL_TokData_t *tokdata,
                                                SESSION *sess,
                                                const struct pqc_oid *oid,
                                                CK_MECHANISM *mech,
                                                OBJECT *base_key_object,
                                                CK_OBJECT_CLASS base_key_class,
                                                CK_KEY_TYPE base_key_type,
                                                OBJECT *derived_key_object,
                                                CK_KEY_TYPE derived_key_type,
                                                CK_ULONG derived_keylen)
{
    CK_RV rc = CKR_OK;
    CK_IBM_ML_KEM_WITH_ECDH_PARAMS *kem_params = NULL;
    CK_BBOOL encapsulate = TRUE;
    OBJECT *ec_key_object = NULL;
    CK_BYTE ecdh_secret_z[MAX_ECDH_SHARED_SECRET_SIZE];
    CK_ULONG ecdh_secret_z_len = sizeof(ecdh_secret_z);
    CK_MECHANISM_TYPE digest_mech;
    CK_ULONG kdf_digest_len;
    CK_ULONG kem_secret_t_len = 0;
    CK_BYTE *kem_secret_t = NULL;
    CK_BYTE *hybrid_secret = NULL;
    CK_ULONG hybrid_secret_len;
    CK_BYTE *value = NULL;
    CK_ULONG value_len;
    CK_BBOOL value_allocated = FALSE;
    CK_ECDH1_DERIVE_PARAMS ecdh_params = { 0 };
    CK_MECHANISM ecdh_mech = { CKM_ECDH1_DERIVE, &ecdh_params,
                               sizeof(ecdh_params) };
    CK_OBJECT_CLASS ec_key_class;
    CK_KEY_TYPE ec_key_type;
    CK_BBOOL flag;

    if (base_key_type != CKK_IBM_ML_KEM) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_TYPE_INCONSISTENT));
        rc = CKR_KEY_TYPE_INCONSISTENT;
        goto out;
    }

    if (mech->pParameter == NULL ||
        mech->ulParameterLen != sizeof(CK_IBM_ML_KEM_WITH_ECDH_PARAMS)) {
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
        rc = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }
    kem_params = mech->pParameter;

    switch (kem_params->mode) {
    case CK_IBM_ML_KEM_ENCAPSULATE:
        encapsulate = TRUE;

        /* pCipher/ulCipherLen is output on encapsulate */
        if (kem_params->ulCipherLen > 0 && kem_params->pCipher == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }
        break;
    case CK_IBM_ML_KEM_DECAPSULATE:
        encapsulate = FALSE;

        /* pCipher/ulCipherLen is input on decapsulate */
        if (kem_params->pCipher == NULL || kem_params->ulCipherLen == 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }
        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
        rc = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }

    if (kem_params->ulSharedDataLen > 0 &&
        kem_params->pSharedData == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
        rc = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }

    /* Optional shared data can only be provided together with a KDF */
    if ((kem_params->kdf == CKD_NULL ||
         kem_params->kdf == CKD_IBM_HYBRID_NULL) &&
        (kem_params->pSharedData != NULL ||
         kem_params->ulSharedDataLen != 0)) {
        TRACE_ERROR("No KDF specified, but shared data ptr is not NULL.\n");
        rc = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }

    if (kem_params->ulPublicDataLen == 0 ||
        kem_params->pPublicData == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
        rc = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }

    /* Perform ECDH first */
    rc = object_mgr_find_in_map1(tokdata, kem_params->hECPrivateKey,
                                 &ec_key_object, READ_LOCK);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to acquire EC private key from handle.\n");
        if (rc == CKR_OBJECT_HANDLE_INVALID)
            rc = CKR_KEY_HANDLE_INVALID;
        goto out;
    }

    if (!template_get_class(ec_key_object->template, &ec_key_class,
                            &ec_key_type)) {
        TRACE_ERROR("Could not find CKA_CLASS in the EC key\n");
        rc = CKR_TEMPLATE_INCOMPLETE;
        goto out;
    }

    if (ec_key_class != CKO_PRIVATE_KEY || ec_key_type != CKK_EC) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_TYPE_INCONSISTENT));
        rc = CKR_KEY_TYPE_INCONSISTENT;
        goto out;
    }

    ecdh_params.kdf = kem_params->kdf;
    ecdh_params.pPublicData = kem_params->pPublicData;
    ecdh_params.ulPublicDataLen = kem_params->ulPublicDataLen;
    ecdh_params.pSharedData = kem_params->pSharedData;
    ecdh_params.ulSharedDataLen = kem_params->ulSharedDataLen;

    rc = tokdata->policy->is_mech_allowed(tokdata->policy, &ecdh_mech,
                                          &ec_key_object->strength,
                                          POLICY_CHECK_DERIVE, sess);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: derive key\n");
        goto out;
    }

    if (!key_object_is_mechanism_allowed(ec_key_object->template,
                                         ecdh_mech.mechanism)) {
        TRACE_ERROR("Mechanism not allowed per CKA_ALLOWED_MECHANISMS.\n");
        rc = CKR_MECHANISM_INVALID;
        goto out;
    }

    rc = template_attribute_get_bool(ec_key_object->template, CKA_DERIVE,
                                     &flag);
    if (rc != CKR_OK || flag != TRUE) {
        TRACE_ERROR("EC private key does not have CKA_DERIVE=TRUE.\n");
        rc = CKR_KEY_FUNCTION_NOT_PERMITTED;
        goto out;
    }

    rc = ckm_ecdh_pkcs_derive(tokdata, sess, kem_params->pPublicData,
                              kem_params->ulPublicDataLen, ec_key_object,
                              ecdh_secret_z, &ecdh_secret_z_len, &ecdh_mech,
                              FALSE);
    if (rc != CKR_OK) {
        TRACE_ERROR("ckm_ecdh_pkcs_derive failed\n");
        goto out;
    }

    /* Perform KEM next */
    rc = openssl_specific_pqc_perform_kem(oid, mech, base_key_object,
                                          base_key_class, encapsulate,
                                          kem_params->pCipher,
                                          &kem_params->ulCipherLen,
                                          &kem_secret_t, &kem_secret_t_len);
    if (rc != CKR_OK) {
        TRACE_ERROR("openssl_specific_pqc_perform_kem failed\n");
        goto out;
    }

    /* concatenate secrets: Z' = Z || T */
    hybrid_secret_len = ecdh_secret_z_len + kem_secret_t_len;
    hybrid_secret = malloc(hybrid_secret_len);
    if (hybrid_secret == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto out;
    }

    memcpy(hybrid_secret, ecdh_secret_z, ecdh_secret_z_len);
    memcpy(hybrid_secret + ecdh_secret_z_len, kem_secret_t, kem_secret_t_len);

    OPENSSL_cleanse(kem_secret_t, kem_secret_t_len);
    OPENSSL_cleanse(ecdh_secret_z, ecdh_secret_z_len);

    /* Apply KDF (if any) */
    switch (kem_params->kdf) {
    case CKD_NULL:
    case CKD_IBM_HYBRID_NULL:
        value = hybrid_secret;
        value_len = hybrid_secret_len;
        if (value_len > derived_keylen) {
            value_len = derived_keylen;
        } else if (value_len < derived_keylen) {
            TRACE_ERROR("%s\n", ock_err(ERR_TEMPLATE_INCONSISTENT));
            rc = CKR_TEMPLATE_INCONSISTENT;
            goto out;
        }
        break;

    case CKD_SHA1_KDF:
    case CKD_SHA224_KDF:
    case CKD_SHA256_KDF:
    case CKD_SHA384_KDF:
    case CKD_SHA512_KDF:
    case CKD_SHA3_224_KDF:
    case CKD_SHA3_256_KDF:
    case CKD_SHA3_384_KDF:
    case CKD_SHA3_512_KDF:
    case CKD_IBM_HYBRID_SHA1_KDF:
    case CKD_IBM_HYBRID_SHA224_KDF:
    case CKD_IBM_HYBRID_SHA256_KDF:
    case CKD_IBM_HYBRID_SHA384_KDF:
    case CKD_IBM_HYBRID_SHA512_KDF:
        rc = digest_from_kdf(kem_params->kdf, &digest_mech);
        if (rc != CKR_OK) {
            TRACE_ERROR("Cannot determine mech from kdf.\n");
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }

        rc = get_sha_size(digest_mech, &kdf_digest_len);
        if (rc != CKR_OK) {
            TRACE_ERROR("Cannot determine SHA digest size.\n");
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto out;
        }

        value_len = derived_keylen;

        if (value_len > ULONG_MAX - kdf_digest_len) {
            TRACE_ERROR("%s\n", ock_err(ERR_KEY_SIZE_RANGE));
            rc = CKR_KEY_SIZE_RANGE;
            goto out;
        }

        /* ckm_kdf_X9_63() needs a buffer of multiple of kdf digest length */
        derived_keylen = ((value_len / kdf_digest_len) + 1) * kdf_digest_len;
        value = malloc(derived_keylen);
        if (value == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rc = CKR_HOST_MEMORY;
            goto out;
        }
        value_allocated = TRUE;

        rc = ckm_kdf_X9_63(tokdata, sess, kem_params->kdf, kdf_digest_len,
                           hybrid_secret, hybrid_secret_len,
                           kem_params->pSharedData, kem_params->ulSharedDataLen,
                           value, derived_keylen);
        if (rc != CKR_OK) {
            TRACE_ERROR("ckm_kdf_X9_63 failed\n");
            goto out;
        }
        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
        rc = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }

    /* Update derived key value in target object */
    rc = template_build_update_attribute(derived_key_object->template,
                                         CKA_VALUE, value, value_len);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_build_update_attribute failed for CKA_VALUE, "
                    "rc=0x%lx.\n", rc);
        goto out;
    }

    switch (derived_key_type) {
    case CKK_GENERIC_SECRET:
    case CKK_AES:
    case CKK_AES_XTS:
        /* Supply CKA_VALUE_LEN since this is required for those key types */
        rc = template_build_update_attribute(derived_key_object->template,
                                             CKA_VALUE_LEN,
                                             (CK_BYTE*)&value_len,
                                             sizeof(value_len));
        if (rc != CKR_OK) {
            TRACE_ERROR("template_build_update_attribute failed for "
                        "CKA_VALUE_LEN, rc=0x%lx.\n", rc);
            goto out;
        }
        break;
    case CKK_DES:
        if (des_check_weak_key(value)) {
            TRACE_ERROR("Derived key is a weak DES key\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
        break;
    default:
        break;
    }

out:
    if (kem_secret_t != NULL) {
        OPENSSL_cleanse(kem_secret_t, kem_secret_t_len);
        free(kem_secret_t);
    }
    if (hybrid_secret != NULL) {
        OPENSSL_cleanse(hybrid_secret, hybrid_secret_len);
        free(hybrid_secret);
    }
    if (value != NULL && value_allocated) {
        OPENSSL_cleanse(value, derived_keylen);
        free(value);
    }
    if (ec_key_object != NULL) {
        object_put(tokdata, ec_key_object, TRUE);
        ec_key_object = NULL;
    }
    OPENSSL_cleanse(ecdh_secret_z, sizeof(ecdh_secret_z));

    return rc;
}

CK_RV openssl_specific_pqc_kem_derive(STDLL_TokData_t *tokdata, SESSION *sess,
                                      const struct pqc_oid *oid,
                                      CK_MECHANISM *mech,
                                      OBJECT *base_key_object,
                                      CK_OBJECT_CLASS base_key_class,
                                      CK_KEY_TYPE base_key_type,
                                      OBJECT *derived_key_object,
                                      CK_KEY_TYPE derived_key_type,
                                      CK_ULONG derived_keylen)
{
    switch (mech->mechanism) {
    case CKM_IBM_KYBER:
    case CKM_IBM_ML_KEM:
        return openssl_specific_pqc_kem(tokdata, sess, oid, mech,
                                        base_key_object, base_key_class,
                                        base_key_type, derived_key_object,
                                        derived_key_type, derived_keylen);
    case CKM_IBM_ML_KEM_WITH_ECDH:
        return openssl_specific_pqc_kem_with_ecdh(tokdata, sess, oid, mech,
                                                  base_key_object,
                                                  base_key_class,
                                                  base_key_type,
                                                  derived_key_object,
                                                  derived_key_type,
                                                  derived_keylen);
    default:
        return CKR_MECHANISM_INVALID;
    }
}

static CK_RV openssl_specific_pqc_en_decapsulate_key(STDLL_TokData_t *tokdata,
                                                     SESSION *sess,
                                                     CK_BBOOL encapsulate,
                                                     CK_BBOOL length_only,
                                                     const struct pqc_oid *oid,
                                                     CK_MECHANISM *mech,
                                                     OBJECT *key_obj,
                                                     CK_ATTRIBUTE *pTemplate,
                                                     CK_ULONG ulAttributeCount,
                                                     CK_BYTE *pCiphertext,
                                                     CK_ULONG *pulCiphertextLen,
                                                     CK_KEY_TYPE keytype,
                                                     CK_ULONG keylen,
                                                     CK_OBJECT_HANDLE *phKey)
{
    CK_RV rc = CKR_OK;
    CK_ULONG secret_len = 0;
    CK_BYTE *secret = NULL;
    OBJECT *new_key_obj = NULL;

    rc = object_mgr_create_skel(tokdata, sess, pTemplate, ulAttributeCount,
                                encapsulate ? MODE_ENCAPS : MODE_DECAPS,
                                CKO_SECRET_KEY, keytype, &new_key_obj);
    if (rc != CKR_OK) {
        TRACE_ERROR("Object Mgr create skeleton failed, rc=0x%lx.\n", rc);
        return rc;
    }

    rc = openssl_specific_pqc_perform_kem(oid, mech, key_obj,
                                          encapsulate ?
                                              CKO_PUBLIC_KEY : CKO_PRIVATE_KEY,
                                          encapsulate,
                                          pCiphertext, pulCiphertextLen,
                                          &secret, &secret_len);
    if (length_only && rc == CKR_BUFFER_TOO_SMALL) {
        rc = CKR_OK;
        goto out;
    }
    if (rc != CKR_OK) {
        TRACE_ERROR("openssl_specific_pqc_perform_kem failed\n");
        goto out;
    }

    if (secret_len < keylen) {
        TRACE_ERROR("Cannot create a key longer that %lu bytes.\n", secret_len);
        rc = CKR_TEMPLATE_INCONSISTENT;
        goto out;
    }

    /* Update key value in new object */
    rc = template_build_update_attribute(new_key_obj->template,
                                         CKA_VALUE, secret, keylen);
    if (rc != CKR_OK) {
        TRACE_ERROR("template_build_update_attribute failed for CKA_VALUE, "
                    "rc=0x%lx.\n", rc);
        goto out;
    }

    switch (keytype) {
    case CKK_GENERIC_SECRET:
    case CKK_AES:
    case CKK_AES_XTS:
        /* Supply CKA_VALUE_LEN since this is required for those key types */
        rc = template_build_update_attribute(new_key_obj->template,
                                             CKA_VALUE_LEN,
                                             (CK_BYTE*)&keylen,
                                             sizeof(keylen));
        if (rc != CKR_OK) {
            TRACE_ERROR("template_build_update_attribute failed for "
                        "CKA_VALUE_LEN, rc=0x%lx.\n", rc);
            goto out;
        }
        break;
    case CKK_DES:
        if (des_check_weak_key(secret)) {
            TRACE_ERROR("Derived key is a weak DES key\n");
            rc = CKR_FUNCTION_FAILED;
            goto out;
        }
        break;
    default:
        break;
    }

    rc = object_mgr_create_final(tokdata, sess, new_key_obj, phKey);
    if (rc != CKR_OK) {
        TRACE_ERROR("Object Mgr create final failed, rc=0x%lx.\n", rc);
        goto out;
    }

out:
    if (secret != NULL) {
        OPENSSL_cleanse(secret, secret_len);
        free(secret);
    }

    if ((rc != CKR_OK || length_only) && new_key_obj != NULL) {
        object_free(new_key_obj);
        if (phKey != NULL)
            *phKey = CK_INVALID_HANDLE;
    }

    return rc;
}

CK_RV openssl_specific_pqc_encapsulate_key(STDLL_TokData_t *tokdata,
                                           SESSION *sess, CK_BBOOL length_only,
                                           const struct pqc_oid *oid,
                                           CK_MECHANISM *mech, OBJECT *key_obj,
                                           CK_ATTRIBUTE *pTemplate,
                                           CK_ULONG ulAttributeCount,
                                           CK_BYTE *pCiphertext,
                                           CK_ULONG *pulCiphertextLen,
                                           CK_KEY_TYPE keytype,
                                           CK_ULONG keylen,
                                           CK_OBJECT_HANDLE *phKey)
{
    return openssl_specific_pqc_en_decapsulate_key(tokdata, sess, TRUE,
                                                   length_only, oid, mech,
                                                   key_obj, pTemplate,
                                                   ulAttributeCount,
                                                   pCiphertext,
                                                   pulCiphertextLen,
                                                   keytype, keylen,phKey);
}

CK_RV openssl_specific_pqc_decapsulate_key(STDLL_TokData_t *tokdata,
                                           SESSION *sess,
                                           const struct pqc_oid *oid,
                                           CK_MECHANISM *mech, OBJECT *key_obj,
                                           CK_ATTRIBUTE *pTemplate,
                                           CK_ULONG ulAttributeCount,
                                           CK_BYTE *pCiphertext,
                                           CK_ULONG ulCiphertextLen,
                                           CK_KEY_TYPE keytype,
                                           CK_ULONG keylen,
                                           CK_OBJECT_HANDLE *phKey)
{
    return openssl_specific_pqc_en_decapsulate_key(tokdata, sess, FALSE,
                                                   FALSE, oid, mech,
                                                   key_obj, pTemplate,
                                                   ulAttributeCount,
                                                   pCiphertext,
                                                   &ulCiphertextLen,
                                                   keytype, keylen, phKey);
}

#endif
