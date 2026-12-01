/*
 * COPYRIGHT (c) International Business Machines Corp. 2020
 *
 * This program is provided under the terms of the Common Public License,
 * version 1.0 (CPL-1.0). Any use, reproduction or distribution for this
 * software constitutes recipient's acceptance of CPL-1.0 terms which can be
 * found in the file LICENSE file or at
 * https://opensource.org/licenses/cpl1.0.php
 */

/* File: tok2tok_transport.c
 *
 * Test driver.  In-depth regression test for PKCS #11
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <memory.h>
#include <unistd.h>

#include <dlfcn.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "pkcs11types.h"
#include "regress.h"
#include "mech_to_str.h"
#include "ec_curves.h"
#include "common.c"
#include <openssl/rsa.h>

CK_RSA_PKCS_OAEP_PARAMS oaep_params_sha1 = {
        .hashAlg = CKM_SHA_1,
        .mgf = CKG_MGF1_SHA1,
        .source = 0,
        .pSourceData = NULL,
        .ulSourceDataLen = 0,
};

CK_RSA_PKCS_OAEP_PARAMS oaep_params_sha1_source = {
        .hashAlg = CKM_SHA_1,
        .mgf = CKG_MGF1_SHA1,
        .source = CKZ_DATA_SPECIFIED,
        .pSourceData = "abc",
        .ulSourceDataLen = 3,
};

CK_RSA_PKCS_OAEP_PARAMS oaep_params_sha256 = {
        .hashAlg = CKM_SHA256,
        .mgf = CKG_MGF1_SHA256,
        .source = 0,
        .pSourceData = NULL,
        .ulSourceDataLen = 0,
};

CK_RSA_PKCS_OAEP_PARAMS oaep_params_sha256_source = {
        .hashAlg = CKM_SHA256,
        .mgf = CKG_MGF1_SHA256,
        .source = CKZ_DATA_SPECIFIED,
        .pSourceData = "abc",
        .ulSourceDataLen = 3,
};

CK_RSA_AES_KEY_WRAP_PARAMS rsa_aeskw_aes_256_oaep_sha1_params = {
        .ulAESKeyBits = 256,
        .pOAEPParams = &oaep_params_sha1,
};

CK_BYTE aes_iv[16] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                       0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f };

CK_BYTE des_iv[8] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07 };

CK_ECDH_AES_KEY_WRAP_PARAMS ecdh_aeskw_aes_256__params = {
        .ulAESKeyBits = 256,
        .kdf = CKD_SHA256_KDF,
        .ulSharedDataLen = 3,
        .pSharedData = (CK_BYTE *)"abc",
};

CK_BYTE gcm_aad[8] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07 };

CK_GCM_PARAMS aes_gcm_param = {
       .pIv = aes_iv,
       .ulIvLen = sizeof(aes_iv),
       .pAAD = gcm_aad,
       .ulAADLen = sizeof(gcm_aad),
       .ulTagBits = 32,
};

CK_EDDSA_PARAMS eddsa_param = {
        .phFlag = FALSE,
        .ulContextDataLen = 0,
        .pContextData = NULL,
};

CK_ECDH1_DERIVE_PARAMS ecdh_param = {
        .kdf = CKD_NULL,
        .ulSharedDataLen = 0,
        .pSharedData = NULL,
        .ulPublicDataLen = 0,
        .pPublicData = NULL,
};

CK_BYTE prime256v1[] = OCK_PRIME256V1;
CK_BYTE ed25519[] = OCK_ED25519;
CK_BYTE ed448[] = OCK_ED448;
CK_BYTE curve25519[] = OCK_CURVE25519;
CK_BYTE curve448[] = OCK_CURVE448;

/* DSA domain parameters (1024-bit prime / 160-bit subprime) */
CK_BYTE dsa_prime[128] = {
    0xba, 0xa2, 0x5b, 0xd9, 0x77, 0xb3, 0xf0, 0x2d, 0xa1, 0x65,
    0xf1, 0x83, 0xa7, 0xc9, 0xf0, 0x8a, 0x51, 0x3f, 0x74, 0xe8,
    0xeb, 0x1f, 0xd7, 0x0a, 0xd5, 0x41, 0xfa, 0x52, 0x3c, 0x1f,
    0x79, 0x15, 0x55, 0x18, 0x45, 0x41, 0x29, 0x27, 0x12, 0x4a,
    0xb4, 0x32, 0xa6, 0xd2, 0xec, 0xe2, 0x82, 0x73, 0xf4, 0x30,
    0x66, 0x1a, 0x31, 0x06, 0x37, 0xd2, 0xb0, 0xe4, 0x26, 0x39,
    0x2a, 0x0e, 0x48, 0xf6, 0x77, 0x94, 0x47, 0xea, 0x7d, 0x99,
    0x22, 0xce, 0x65, 0x61, 0x82, 0xd5, 0xe3, 0xfc, 0x15, 0x3f,
    0xff, 0xff, 0xc8, 0xb9, 0x4f, 0x37, 0xbf, 0x7a, 0xa6, 0x6a,
    0xbe, 0xff, 0xa9, 0xdf, 0xfd, 0xed, 0x4a, 0xb6, 0x83, 0xd6,
    0x0f, 0xea, 0xf6, 0x90, 0x4f, 0x12, 0x8e, 0x09, 0x6e, 0x3c,
    0x0a, 0x6d, 0x2e, 0xfb, 0xb3, 0x79, 0x90, 0x8e, 0x39, 0xc0,
    0x86, 0x0e, 0x5d, 0xf0, 0x56, 0xcd, 0x26, 0x45
};

CK_BYTE dsa_subprime[20] = {
    0x9f, 0x3d, 0x47, 0x13, 0xa3, 0xff, 0x93, 0xbb, 0x4a, 0xa6,
    0xb0, 0xf1, 0x7e, 0x54, 0x1e, 0xba, 0xf0, 0x66, 0x03, 0x61
};

CK_BYTE dsa_base[128] = {
    0x1a, 0x5b, 0xfe, 0x12, 0xba, 0x85, 0x8e, 0x9b, 0x08, 0x86,
    0xd1, 0x43, 0x9b, 0x4a, 0xaf, 0x44, 0x31, 0xdf, 0xa1, 0x57,
    0xd8, 0xe0, 0xec, 0x34, 0x07, 0x4b, 0x78, 0x8e, 0x3c, 0x62,
    0x47, 0x4c, 0x2f, 0x5d, 0xd3, 0x31, 0x2c, 0xe9, 0xdd, 0x59,
    0xc5, 0xe7, 0x2e, 0x06, 0x40, 0x6c, 0x72, 0x9c, 0x95, 0xc6,
    0xa4, 0x2a, 0x1c, 0x1c, 0x45, 0xb9, 0xf3, 0xdc, 0x83, 0xb6,
    0xc6, 0xdd, 0x94, 0x45, 0x4f, 0x74, 0xc6, 0x55, 0x36, 0x54,
    0xba, 0x20, 0xad, 0x9a, 0xb6, 0xe3, 0x20, 0xf2, 0xdd, 0xd3,
    0x66, 0x19, 0xeb, 0x53, 0xf5, 0x88, 0x35, 0xe1, 0xea, 0xe8,
    0xd4, 0x57, 0xe1, 0x3d, 0xea, 0xd5, 0x00, 0xc2, 0xa4, 0xf5,
    0xff, 0xfb, 0x0b, 0xfb, 0xa2, 0xb9, 0xf1, 0x49, 0x46, 0x9d,
    0x11, 0xa5, 0xb1, 0x94, 0x52, 0x47, 0x6e, 0x2e, 0x79, 0x4b,
    0xc5, 0x18, 0xe9, 0xbc, 0xff, 0xae, 0x34, 0x7f
};

/* DH domain parameters (1024-bit prime) */
CK_BYTE dh_prime[128] = {
    0xd5, 0xb1, 0xaa, 0x6a, 0x3b, 0x85, 0x50, 0xf0, 0xe2,
    0xea, 0x6b, 0xec, 0x26, 0x3b, 0xe0, 0xbf, 0x7a, 0x82,
    0x45, 0x1b, 0xa8, 0x0a, 0x54, 0x2e, 0x14, 0x2c, 0xc2,
    0x58, 0xb1, 0xf5, 0x59, 0xec, 0x7d, 0x16, 0x9e, 0x00,
    0x62, 0xb3, 0xa7, 0xdc, 0x38, 0x6f, 0x64, 0x40, 0xfc,
    0x0d, 0x3e, 0x0b, 0x66, 0x13, 0x5e, 0xa5, 0x84, 0x90,
    0x26, 0x62, 0xcf, 0x5a, 0x14, 0x72, 0x2d, 0x1b, 0x37,
    0x7e, 0x8a, 0x4b, 0xc0, 0xb7, 0xf2, 0x63, 0xd1, 0xaa,
    0x51, 0x92, 0x96, 0x18, 0xae, 0xb9, 0xfd, 0x5f, 0x9d,
    0x5d, 0xdf, 0x75, 0xa9, 0x80, 0x3d, 0xaa, 0xc2, 0x54,
    0x00, 0xcc, 0xc1, 0x9e, 0x31, 0x4d, 0x22, 0x31, 0x44,
    0xe9, 0x69, 0x34, 0xae, 0xcf, 0xcd, 0x6d, 0xf6, 0xe9,
    0x37, 0x20, 0xa4, 0xd3, 0x85, 0x24, 0xff, 0x9f, 0x39,
    0xeb, 0x78, 0xf2, 0xd1, 0xc3, 0xf9, 0x66, 0xab, 0xbd,
    0x2d, 0xd3
};

CK_BYTE dh_base[128] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x02
};

struct wrapping_mech_info {
    char *name;
    CK_MECHANISM wrapping_mech;
    CK_MECHANISM wrapping_key_gen_mech;
    CK_ULONG rsa_modbits;
    CK_ULONG rsa_publ_exp_len;
    CK_BYTE rsa_publ_exp[4];
    CK_ULONG sym_keylen;
    CK_BYTE ec_parms_len;
    CK_BYTE *ec_parms;
};

struct wrapping_mech_info wrapping_tests[] = {
    {
        .name = "Wrap/Unwrap with RSA 512 PKCS",
        .wrapping_mech = { CKM_RSA_PKCS, 0, 0 },
        .wrapping_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .rsa_modbits = 512,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "Wrap/Unwrap with RSA 1024 PKCS",
        .wrapping_mech = { CKM_RSA_PKCS, 0, 0 },
        .wrapping_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .rsa_modbits = 1024,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "Wrap/Unwrap with RSA 2048 PKCS",
        .wrapping_mech = { CKM_RSA_PKCS, 0, 0 },
        .wrapping_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .rsa_modbits = 2048,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "Wrap/Unwrap with RSA 8192 PKCS",
        .wrapping_mech = { CKM_RSA_PKCS, 0, 0 },
        .wrapping_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .rsa_modbits = 8192,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "Wrap/Unwrap with RSA 1024 PKCS OAEP (SHA1)",
        .wrapping_mech = { CKM_RSA_PKCS_OAEP, &oaep_params_sha1,
                           sizeof(CK_RSA_PKCS_OAEP_PARAMS) },
        .wrapping_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .rsa_modbits = 1024,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "Wrap/Unwrap with RSA 1024 PKCS OAEP (SHA1, source data)",
        .wrapping_mech = { CKM_RSA_PKCS_OAEP, &oaep_params_sha1_source,
                           sizeof(CK_RSA_PKCS_OAEP_PARAMS) },
        .wrapping_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .rsa_modbits = 1024,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "Wrap/Unwrap with RSA 1024 PKCS OAEP (SHA256)",
        .wrapping_mech = { CKM_RSA_PKCS_OAEP, &oaep_params_sha256,
                           sizeof(CK_RSA_PKCS_OAEP_PARAMS) },
        .wrapping_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .rsa_modbits = 1024,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "Wrap/Unwrap with RSA 1024 PKCS OAEP (SHA256, source data)",
        .wrapping_mech = { CKM_RSA_PKCS_OAEP, &oaep_params_sha256_source,
                           sizeof(CK_RSA_PKCS_OAEP_PARAMS) },
        .wrapping_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .rsa_modbits = 1024,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "Wrap/Unwrap with AES 128 ECB",
        .wrapping_mech = { CKM_AES_ECB, 0, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 16,
    },
    {
        .name = "Wrap/Unwrap with AES 192 ECB",
        .wrapping_mech = { CKM_AES_ECB, 0, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 24,
    },
    {
        .name = "Wrap/Unwrap with AES 256 ECB",
        .wrapping_mech = { CKM_AES_ECB, 0, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 32,
    },
    {
        .name = "Wrap/Unwrap with AES 128 CBC",
        .wrapping_mech = { CKM_AES_CBC, aes_iv, sizeof(aes_iv) },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 16,
    },
    {
        .name = "Wrap/Unwrap with AES 192 CBC",
        .wrapping_mech = { CKM_AES_CBC, aes_iv, sizeof(aes_iv) },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 24,
    },
    {
        .name = "Wrap/Unwrap with AES 256 CBC",
        .wrapping_mech = { CKM_AES_CBC, aes_iv, sizeof(aes_iv) },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 32,
    },
    {
        .name = "Wrap/Unwrap with AES 128 CBC PAD",
        .wrapping_mech = { CKM_AES_CBC_PAD, aes_iv, sizeof(aes_iv) },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 16,
    },
    {
        .name = "Wrap/Unwrap with AES 192 CBC PAD",
        .wrapping_mech = { CKM_AES_CBC_PAD, aes_iv, sizeof(aes_iv) },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 24,
    },
    {
        .name = "Wrap/Unwrap with AES 256 CBC PAD",
        .wrapping_mech = { CKM_AES_CBC_PAD, aes_iv, sizeof(aes_iv) },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 32,
    },
    {
        .name = "Wrap/Unwrap with AES 128 GCM",
        .wrapping_mech = { CKM_AES_GCM, &aes_gcm_param, sizeof(aes_gcm_param) },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 16,
    },
    {
        .name = "Wrap/Unwrap with AES 192 GCM",
        .wrapping_mech = { CKM_AES_GCM, &aes_gcm_param, sizeof(aes_gcm_param) },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 24,
    },
    {
        .name = "Wrap/Unwrap with AES 256 GCM",
        .wrapping_mech = { CKM_AES_GCM, &aes_gcm_param, sizeof(aes_gcm_param) },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 32,
    },
    {
        .name = "Wrap/Unwrap with AES 128 XTS",
        .wrapping_mech = { CKM_AES_XTS, aes_iv, sizeof(aes_iv) },
        .wrapping_key_gen_mech = { CKM_AES_XTS_KEY_GEN, 0, 0 },
        .sym_keylen = 32,
    },
    {
        .name = "Wrap/Unwrap with AES 256 XTS",
        .wrapping_mech = { CKM_AES_XTS, aes_iv, sizeof(aes_iv) },
        .wrapping_key_gen_mech = { CKM_AES_XTS_KEY_GEN, 0, 0 },
        .sym_keylen = 64,
    },
    {
        .name = "Wrap/Unwrap with AES 128 KEY WRAP",
        .wrapping_mech = { CKM_AES_KEY_WRAP, NULL, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 16,
    },
    {
        .name = "Wrap/Unwrap with AES 192 KEY WRAP",
        .wrapping_mech = { CKM_AES_KEY_WRAP, NULL, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 24,
    },
    {
        .name = "Wrap/Unwrap with AES 256 KEY WRAP",
        .wrapping_mech = { CKM_AES_KEY_WRAP, NULL, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 32,
    },
    {
        .name = "Wrap/Unwrap with AES 128 KEY WRAP PAD",
        .wrapping_mech = { CKM_AES_KEY_WRAP_PAD, NULL, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 16,
    },
    {
        .name = "Wrap/Unwrap with AES 192 KEY WRAP PAD",
        .wrapping_mech = { CKM_AES_KEY_WRAP_PAD, NULL, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 24,
    },
    {
        .name = "Wrap/Unwrap with AES 256 KEY WRAP PAD",
        .wrapping_mech = { CKM_AES_KEY_WRAP_PAD, NULL, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 32,
    },
    {
        .name = "Wrap/Unwrap with AES 128 KEY WRAP KWP",
        .wrapping_mech = { CKM_AES_KEY_WRAP_KWP, NULL, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 16,
    },
    {
        .name = "Wrap/Unwrap with AES 192 KEY WRAP KWP",
        .wrapping_mech = { CKM_AES_KEY_WRAP_KWP, NULL, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 24,
    },
    {
        .name = "Wrap/Unwrap with AES 256 KEY WRAP KWP",
        .wrapping_mech = { CKM_AES_KEY_WRAP_KWP, NULL, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 32,
    },
    {
        .name = "Wrap/Unwrap with AES 128 KEY WRAP PKCS7",
        .wrapping_mech = { CKM_AES_KEY_WRAP_PKCS7, NULL, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 16,
    },
    {
        .name = "Wrap/Unwrap with AES 192 KEY WRAP PKCS7",
        .wrapping_mech = { CKM_AES_KEY_WRAP_PKCS7, NULL, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 24,
    },
    {
        .name = "Wrap/Unwrap with AES 256 KEY WRAP PKCS7",
        .wrapping_mech = { CKM_AES_KEY_WRAP_PKCS7, NULL, 0 },
        .wrapping_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .sym_keylen = 32,
    },
    {
        .name = "Wrap/Unwrap with RSA 2048 AES KEY WRAP (AES 256, OAEP SHA-1)",
        .wrapping_mech = { CKM_RSA_AES_KEY_WRAP,
                           &rsa_aeskw_aes_256_oaep_sha1_params,
                           sizeof(CK_RSA_AES_KEY_WRAP_PARAMS) },
        .wrapping_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .rsa_modbits = 2048,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "Wrap/Unwrap with RSA 4096 AES KEY WRAP (AES 256, OAEP SHA-1)",
        .wrapping_mech = { CKM_RSA_AES_KEY_WRAP,
                           &rsa_aeskw_aes_256_oaep_sha1_params,
                           sizeof(CK_RSA_AES_KEY_WRAP_PARAMS) },
        .wrapping_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .rsa_modbits = 4096,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "Wrap/Unwrap with RSA 8192 AES KEY WRAP (AES 256, OAEP SHA-1)",
        .wrapping_mech = { CKM_RSA_AES_KEY_WRAP,
                           &rsa_aeskw_aes_256_oaep_sha1_params,
                           sizeof(CK_RSA_AES_KEY_WRAP_PARAMS) },
        .wrapping_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .rsa_modbits = 8192,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "Wrap/Unwrap with ECDH AES KEY WRAP (AES 256, P-256)",
        .wrapping_mech = { CKM_ECDH_AES_KEY_WRAP,
                           &ecdh_aeskw_aes_256__params,
                           sizeof(CK_ECDH_AES_KEY_WRAP_PARAMS) },
        .wrapping_key_gen_mech = { CKM_EC_KEY_PAIR_GEN, 0, 0 },
        .ec_parms = prime256v1,
        .ec_parms_len = sizeof(prime256v1),
    },
    {
        .name = "Wrap/Unwrap with ECDH AES KEY WRAP (AES 256, X25519)",
        .wrapping_mech = { CKM_ECDH_AES_KEY_WRAP,
                           &ecdh_aeskw_aes_256__params,
                           sizeof(CK_ECDH_AES_KEY_WRAP_PARAMS) },
        .wrapping_key_gen_mech = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, 0, 0 },
        .ec_parms = curve25519,
        .ec_parms_len = sizeof(curve25519),
    },
    {
        .name = "Wrap/Unwrap with ECDH-COF AES KEY WRAP (AES 256, P-256)",
        .wrapping_mech = { CKM_ECDH_COF_AES_KEY_WRAP,
                           &ecdh_aeskw_aes_256__params,
                           sizeof(CK_ECDH_AES_KEY_WRAP_PARAMS) },
        .wrapping_key_gen_mech = { CKM_EC_KEY_PAIR_GEN, 0, 0 },
        .ec_parms = prime256v1,
        .ec_parms_len = sizeof(prime256v1),
    },
    {
        .name = "Wrap/Unwrap with ECDH-X AES KEY WRAP (AES 256, X25519)",
        .wrapping_mech = { CKM_ECDH_X_AES_KEY_WRAP,
                           &ecdh_aeskw_aes_256__params,
                           sizeof(CK_ECDH_AES_KEY_WRAP_PARAMS) },
        .wrapping_key_gen_mech = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, 0, 0 },
        .ec_parms = curve25519,
        .ec_parms_len = sizeof(curve25519),
    },
    {
        .name = "Wrap/Unwrap with DES ECB",
        .wrapping_mech = { CKM_DES_ECB, 0, 0 },
        .wrapping_key_gen_mech = { CKM_DES_KEY_GEN, 0, 0 },
    },
    {
        .name = "Wrap/Unwrap with DES CBC",
        .wrapping_mech = { CKM_DES_CBC, des_iv, sizeof(des_iv) },
        .wrapping_key_gen_mech = { CKM_DES_KEY_GEN, 0, 0 },
    },
    {
        .name = "Wrap/Unwrap with DES CBC PAD",
        .wrapping_mech = { CKM_DES_CBC_PAD, des_iv, sizeof(des_iv) },
        .wrapping_key_gen_mech = { CKM_DES_KEY_GEN, 0, 0 },
    },
    {
        .name = "Wrap/Unwrap with DES2 ECB",
        .wrapping_mech = { CKM_DES3_ECB, 0, 0 },
        .wrapping_key_gen_mech = { CKM_DES2_KEY_GEN, 0, 0 },
    },
    {
        .name = "Wrap/Unwrap with DES2 CBC",
        .wrapping_mech = { CKM_DES3_CBC, des_iv, sizeof(des_iv) },
        .wrapping_key_gen_mech = { CKM_DES2_KEY_GEN, 0, 0 },
    },
    {
        .name = "Wrap/Unwrap with DES2 CBC PAD",
        .wrapping_mech = { CKM_DES3_CBC_PAD, des_iv, sizeof(des_iv) },
        .wrapping_key_gen_mech = { CKM_DES2_KEY_GEN, 0, 0 },
    },
    {
        .name = "Wrap/Unwrap with DES3 ECB",
        .wrapping_mech = { CKM_DES3_ECB, 0, 0 },
        .wrapping_key_gen_mech = { CKM_DES3_KEY_GEN, 0, 0 },
    },
    {
        .name = "Wrap/Unwrap with DES3 CBC",
        .wrapping_mech = { CKM_DES3_CBC, des_iv, sizeof(des_iv) },
        .wrapping_key_gen_mech = { CKM_DES3_KEY_GEN, 0, 0 },
    },
    {
        .name = "Wrap/Unwrap with DES3 CBC PAD",
        .wrapping_mech = { CKM_DES3_CBC_PAD, des_iv, sizeof(des_iv) },
        .wrapping_key_gen_mech = { CKM_DES3_KEY_GEN, 0, 0 },
    },
};

#define NUM_WRAPPING_TESTS sizeof(wrapping_tests) / \
                                sizeof(struct wrapping_mech_info)

struct wrapped_mech_info {
    char *name;
    CK_MECHANISM wrapped_key_gen_mech;
    CK_ULONG rsa_modbits;
    CK_ULONG rsa_publ_exp_len;
    CK_BYTE rsa_publ_exp[4];
    CK_ULONG sym_keylen;
    CK_BYTE *ec_params;
    CK_ULONG ec_params_len;
    CK_ULONG pqc_keyform;
    CK_MECHANISM operation_mech;
    CK_BYTE *dsa_prime;
    CK_ULONG dsa_prime_len;
    CK_BYTE *dsa_subprime;
    CK_ULONG dsa_subprime_len;
    CK_BYTE *dsa_base;
    CK_ULONG dsa_base_len;
    CK_BYTE *dh_prime;
    CK_ULONG dh_prime_len;
    CK_BYTE *dh_base;
    CK_ULONG dh_base_len;
};

struct wrapped_mech_info wrapped_key_tests[] = {
    {
        .name = "key type AES 128",
        .wrapped_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .operation_mech = { CKM_AES_ECB, 0, 0 },
        .sym_keylen = 16,
    },
    {
        .name = "key type AES 192",
        .wrapped_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .operation_mech = { CKM_AES_ECB, 0, 0 },
        .sym_keylen = 24,
    },
    {
        .name = "key type AES 256",
        .wrapped_key_gen_mech = { CKM_AES_KEY_GEN, 0, 0 },
        .operation_mech = { CKM_AES_ECB, 0, 0 },
        .sym_keylen = 32,
    },
    {
        .name = "key type AES-XTS 128",
        .wrapped_key_gen_mech = { CKM_AES_XTS_KEY_GEN, 0, 0 },
        .operation_mech = { CKM_AES_XTS, aes_iv, sizeof(aes_iv) },
        .sym_keylen = 32,
    },
    {
        .name = "key type AES-XTS 256",
        .wrapped_key_gen_mech = { CKM_AES_XTS_KEY_GEN, 0, 0 },
        .operation_mech = { CKM_AES_XTS, aes_iv, sizeof(aes_iv) },
        .sym_keylen = 64,
    },
    {
        .name = "key type DES3",
        .wrapped_key_gen_mech = { CKM_DES3_KEY_GEN, 0, 0 },
        .operation_mech = { CKM_DES3_ECB, 0, 0 },
    },
    {
        .name = "key type DES2",
        .wrapped_key_gen_mech = { CKM_DES2_KEY_GEN, 0, 0 },
        .operation_mech = { CKM_DES3_ECB, 0, 0 },
    },
    {
        .name = "key type DES",
        .wrapped_key_gen_mech = { CKM_DES_KEY_GEN, 0, 0 },
        .operation_mech = { CKM_DES_ECB, 0, 0 },
    },
    {
        .name = "key type GENERIC SECRET",
        .wrapped_key_gen_mech = { CKM_GENERIC_SECRET_KEY_GEN, 0, 0 },
        .operation_mech = { CKM_SHA_1_HMAC, 0, 0 },
        .sym_keylen = 32,
    },
    {
        .name = "key type SHA-1 HMAC",
        .wrapped_key_gen_mech = { CKM_SHA_1_KEY_GEN, 0, 0 },
        .operation_mech = { CKM_SHA_1_HMAC, 0, 0 },
        .sym_keylen = 32,
    },
    {
        .name = "key type RSA PKCS 512",
        .wrapped_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_RSA_PKCS, 0, 0 },
        .rsa_modbits = 512,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "key type RSA PKCS 1024",
        .wrapped_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_RSA_PKCS, 0, 0 },
        .rsa_modbits = 1024,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "key type RSA PKCS 2048",
        .wrapped_key_gen_mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_RSA_PKCS, 0, 0 },
        .rsa_modbits = 2048,
        .rsa_publ_exp_len = 3,
        .rsa_publ_exp = {0x01, 0x00, 0x01},
    },
    {
        .name = "key type EC",
        .wrapped_key_gen_mech = { CKM_EC_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_ECDSA, 0, 0 },
        .ec_params = prime256v1,
        .ec_params_len = sizeof(prime256v1),
    },
    {
        .name = "key type EC-Edwards 25519",
        .wrapped_key_gen_mech = { CKM_EC_EDWARDS_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_EDDSA, NULL, 0 },
        .ec_params = ed25519,
        .ec_params_len = sizeof(ed25519),
    },
    {
        .name = "key type EC-Edwards 448",
        .wrapped_key_gen_mech = { CKM_EC_EDWARDS_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_EDDSA, &eddsa_param, sizeof(eddsa_param) },
        .ec_params = ed448,
        .ec_params_len = sizeof(ed448),
    },
    {
        .name = "key type EC-Montgomery 25519",
        .wrapped_key_gen_mech = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_ECDH1_DERIVE, &ecdh_param, sizeof(ecdh_param) },
        .ec_params = curve25519,
        .ec_params_len = sizeof(curve25519),
    },
    {
        .name = "key type EC-Edwards 448",
        .wrapped_key_gen_mech = { CKM_EC_MONTGOMERY_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_ECDH1_DERIVE, &ecdh_param, sizeof(ecdh_param) },
        .ec_params = curve448,
        .ec_params_len = sizeof(curve448),
    },
    {
        .name = "key type IBM Dilithium R2 6-5",
        .wrapped_key_gen_mech = { CKM_IBM_DILITHIUM, 0, 0 },
        .operation_mech = { CKM_IBM_DILITHIUM, 0, 0 },
        .pqc_keyform = CK_IBM_DILITHIUM_KEYFORM_ROUND2_65,
    },
    {
        .name = "key type IBM Dilithium R3 6-5",
        .wrapped_key_gen_mech = { CKM_IBM_DILITHIUM, 0, 0 },
        .operation_mech = { CKM_IBM_DILITHIUM, 0, 0 },
        .pqc_keyform = CK_IBM_DILITHIUM_KEYFORM_ROUND3_65,
    },
    {
        .name = "key type IBM ML-DSA 44",
        .wrapped_key_gen_mech = { CKM_IBM_ML_DSA_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_IBM_ML_DSA, 0, 0 },
        .pqc_keyform = CKP_IBM_ML_DSA_44,
    },
    {
        .name = "key type IBM ML-DSA 65",
        .wrapped_key_gen_mech = { CKM_IBM_ML_DSA_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_IBM_ML_DSA, 0, 0 },
        .pqc_keyform = CKP_IBM_ML_DSA_65,
    },
    {
        .name = "key type IBM ML-DSA 87",
        .wrapped_key_gen_mech = { CKM_IBM_ML_DSA_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_IBM_ML_DSA, 0, 0 },
        .pqc_keyform = CKP_IBM_ML_DSA_87,
    },
    {
        .name = "key type IBM ML-KEM 512 (using CKM_IBM_ML_KEM)",
        .wrapped_key_gen_mech = { CKM_IBM_ML_KEM_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_IBM_ML_KEM, 0, 0 },
        .pqc_keyform = CKP_IBM_ML_KEM_512,
    },
    {
        .name = "key type IBM ML-KEM 768 (using CKM_IBM_ML_KEM)",
        .wrapped_key_gen_mech = { CKM_IBM_ML_KEM_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_IBM_ML_KEM, 0, 0 },
        .pqc_keyform = CKP_IBM_ML_KEM_768,
    },
    {
        .name = "key type IBM ML-KEM 1024 (using CKM_IBM_ML_KEM)",
        .wrapped_key_gen_mech = { CKM_IBM_ML_KEM_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_IBM_ML_KEM, 0, 0 },
        .pqc_keyform = CKP_IBM_ML_KEM_1024,
    },
    {
        .name = "key type IBM ML-KEM 512 (using CKM_IBM_ML_KEM_WITH_ECDH)",
        .wrapped_key_gen_mech = { CKM_IBM_ML_KEM_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_IBM_ML_KEM_WITH_ECDH, 0, 0 },
        .pqc_keyform = CKP_IBM_ML_KEM_512,
    },
    {
        .name = "key type IBM ML-KEM 768 (using CKM_IBM_ML_KEM_WITH_ECDH)",
        .wrapped_key_gen_mech = { CKM_IBM_ML_KEM_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_IBM_ML_KEM_WITH_ECDH, 0, 0 },
        .pqc_keyform = CKP_IBM_ML_KEM_768,
    },
    {
        .name = "key type IBM ML-KEM 1024 (using CKM_IBM_ML_KEM_WITH_ECDH)",
        .wrapped_key_gen_mech = { CKM_IBM_ML_KEM_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_IBM_ML_KEM_WITH_ECDH, 0, 0 },
        .pqc_keyform = CKP_IBM_ML_KEM_1024,
    },
    {
        .name = "key type ML-DSA 44",
        .wrapped_key_gen_mech = { CKM_ML_DSA_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_ML_DSA, 0, 0 },
        .pqc_keyform = CKP_ML_DSA_44,
    },
    {
        .name = "key type ML-DSA 65",
        .wrapped_key_gen_mech = { CKM_ML_DSA_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_ML_DSA, 0, 0 },
        .pqc_keyform = CKP_ML_DSA_65,
    },
    {
        .name = "key type ML-DSA 87",
        .wrapped_key_gen_mech = { CKM_ML_DSA_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_ML_DSA, 0, 0 },
        .pqc_keyform = CKP_ML_DSA_87,
    },
    {
        .name = "key type ML-KEM 512",
        .wrapped_key_gen_mech = { CKM_ML_KEM_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_ML_KEM, 0, 0 },
        .pqc_keyform = CKP_ML_KEM_512,
    },
    {
        .name = "key type ML-KEM 768",
        .wrapped_key_gen_mech = { CKM_ML_KEM_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_ML_KEM, 0, 0 },
        .pqc_keyform = CKP_ML_KEM_768,
    },
    {
        .name = "key type ML-KEM 1024",
        .wrapped_key_gen_mech = { CKM_ML_KEM_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_ML_KEM, 0, 0 },
        .pqc_keyform = CKP_ML_KEM_1024,
    },
    {
        .name = "key type DSA 1024",
        .wrapped_key_gen_mech = { CKM_DSA_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_DSA, 0, 0 },
        .dsa_prime = dsa_prime,
        .dsa_prime_len = sizeof(dsa_prime),
        .dsa_subprime = dsa_subprime,
        .dsa_subprime_len = sizeof(dsa_subprime),
        .dsa_base = dsa_base,
        .dsa_base_len = sizeof(dsa_base),
    },
    {
        .name = "key type DH 1024",
        .wrapped_key_gen_mech = { CKM_DH_PKCS_KEY_PAIR_GEN, 0, 0 },
        .operation_mech = { CKM_DH_PKCS_DERIVE, 0, 0 },
        .dh_prime = dh_prime,
        .dh_prime_len = sizeof(dh_prime),
        .dh_base = dh_base,
        .dh_base_len = sizeof(dh_base),
    },
};

#define NUM_WRAPPED_KEY_TESTS sizeof(wrapped_key_tests) / \
		                            sizeof(struct wrapped_mech_info)

CK_SLOT_ID slot_id1 = 1, slot_id2 = 2;
CK_SESSION_HANDLE session1 = CK_INVALID_HANDLE;
CK_SESSION_HANDLE session2 = CK_INVALID_HANDLE;
CK_OBJECT_HANDLE sym_wrap_key1 = CK_INVALID_HANDLE;
CK_OBJECT_HANDLE sym_wrap_key2 = CK_INVALID_HANDLE;
CK_OBJECT_HANDLE publ_wrap_key1 = CK_INVALID_HANDLE;
CK_OBJECT_HANDLE publ_wrap_key2 = CK_INVALID_HANDLE;
CK_OBJECT_HANDLE priv_wrap_key2 = CK_INVALID_HANDLE;

CK_RV do_perform_operation(CK_MECHANISM *mech,
                           CK_SLOT_ID slot1,
                           CK_SESSION_HANDLE sess1,
                           CK_OBJECT_HANDLE sym_key1,
                           CK_OBJECT_HANDLE publ_key1,
                           CK_OBJECT_HANDLE priv_key1,
                           CK_SLOT_ID slot2,
                           CK_SESSION_HANDLE sess2,
                           CK_OBJECT_HANDLE sym_key2,
                           CK_OBJECT_HANDLE priv_key2)
{
    CK_RV rc;
    CK_MECHANISM_INFO mech_info;
    CK_BBOOL encr = FALSE, decr = FALSE, sign = FALSE, verify = FALSE;
    CK_BBOOL encaps = FALSE, decaps = FALSE;
    CK_BBOOL derive = FALSE;
    CK_ULONG input_size, cipher_size, output_size;
    CK_BYTE input_data[32] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                               0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
                               0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
                               0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f};
    CK_BYTE cipher_data[OPENSSL_RSA_MAX_MODULUS_BITS / 8];
    CK_BYTE output_data[8192];
    CK_OBJECT_HANDLE encr_key, decr_key, sign_key, verify_key;
    CK_IBM_ML_KEM_PARAMS ml_kem_params;
    CK_IBM_ML_KEM_WITH_ECDH_PARAMS ml_kem_ecdh_params;
    CK_ECDH1_DERIVE_PARAMS derive_params;
    CK_OBJECT_CLASS class = CKO_SECRET_KEY;
    CK_KEY_TYPE key_type = CKK_AES;
    CK_KEY_TYPE gs_key_type = CKK_GENERIC_SECRET;
    CK_BBOOL true = CK_TRUE;
    CK_BBOOL false = CK_FALSE;
    CK_ULONG secret_key_len = 32;
    CK_ATTRIBUTE  derive_tmpl[] = {
        {CKA_CLASS, &class, sizeof(class)},
        {CKA_KEY_TYPE, &key_type, sizeof(key_type)},
        {CKA_SENSITIVE, &false, sizeof(false)},
        {CKA_VALUE_LEN, &secret_key_len, sizeof(secret_key_len)},
        {CKA_ENCRYPT, &true, sizeof(true)},
        {CKA_DECRYPT, &true, sizeof(true)},
        {CKA_SIGN, &true, sizeof(true)},
        {CKA_VERIFY, &true, sizeof(true)},
    };
    CK_ULONG derive_tmpl_len = sizeof(derive_tmpl) / sizeof(CK_ATTRIBUTE);
    CK_ULONG dh_secret_len = 0;
    CK_ATTRIBUTE dh_derive_tmpl[] = {
        {CKA_CLASS, &class, sizeof(class)},
        {CKA_KEY_TYPE, &gs_key_type, sizeof(gs_key_type)},
        {CKA_SENSITIVE, &false, sizeof(false)},
        {CKA_VALUE_LEN, &dh_secret_len, sizeof(dh_secret_len)},
        {CKA_SIGN, &true, sizeof(true)},
        {CKA_VERIFY, &true, sizeof(true)},
    };
    CK_ULONG dh_derive_tmpl_len = sizeof(dh_derive_tmpl) / sizeof(CK_ATTRIBUTE);
    CK_MECHANISM sha1_hmac_mech = { CKM_SHA_1_HMAC, NULL, 0 };
    CK_OBJECT_HANDLE key1 = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE key2 = CK_INVALID_HANDLE;
    CK_MECHANISM kem_mech;
    CK_MECHANISM ecdh_mech;
    CK_BYTE ec_point[64];
    CK_ATTRIBUTE ec_point_attr = { CKA_EC_POINT, ec_point, sizeof(ec_point) };
    CK_MECHANISM aes_ebc_mech = { CKM_AES_ECB, NULL, 0 };
    CK_OBJECT_HANDLE ec_publ_key1 = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE ec_priv_key1 = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE ec_publ_key2 = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE ec_priv_key2 = CK_INVALID_HANDLE;
    CK_BYTE pubkey1_value[256];
    CK_BYTE pubkey2_value[256];
    CK_ATTRIBUTE  extr_tmpl1[] = {
        {CKA_EC_POINT, pubkey1_value, sizeof(pubkey1_value)},
    };
    CK_ULONG extr_tmpl1_len = sizeof(extr_tmpl1)/sizeof(CK_ATTRIBUTE);
    CK_ATTRIBUTE  extr_tmpl2[] = {
        {CKA_EC_POINT, pubkey2_value, sizeof(pubkey2_value)},
    };
    CK_ULONG extr_tmpl2_len = sizeof(extr_tmpl2)/sizeof(CK_ATTRIBUTE);
    CK_BYTE dh_prime_value[256];
    CK_ATTRIBUTE dh_attrs[] = {
        { CKA_VALUE, pubkey1_value, sizeof(pubkey1_value) },
        { CKA_PRIME, dh_prime_value, sizeof(dh_prime_value) },
    };
    CK_MECHANISM dh_mech;

    /* Check if Encrypt/Decrypt or Sign/Verify is supported */
    rc = funcs->C_GetMechanismInfo(slot1, mech->mechanism, &mech_info);
    if (rc != CKR_OK) {
        testcase_error("C_GetMechanismInfo on slot %lu, rc=%s", slot1,
                       p11_get_ckr(rc));
        return rc;
    }
    encr = (mech_info.flags & CKF_ENCRYPT) != 0;
    sign = (mech_info.flags & CKF_SIGN) != 0;
    derive = (mech_info.flags & CKF_DERIVE) != 0;
    encaps = (mech_info.flags & CKF_ENCAPSULATE) != 0;

    rc = funcs->C_GetMechanismInfo(slot2, mech->mechanism, &mech_info);
    if (rc != CKR_OK) {
        testcase_error("C_GetMechanismInfo on slot %lu, rc=%s", slot2,
                       p11_get_ckr(rc));
        return rc;
    }

    decr = (mech_info.flags & CKF_DECRYPT) != 0;
    verify = (mech_info.flags & CKF_VERIFY) != 0;
    derive &= ((mech_info.flags & CKF_DERIVE) != 0);
    decaps = (mech_info.flags & CKF_DECAPSULATE) != 0;

    if (encr && decr) {
        /* Perform Encrypt/Decrypt operation */
        switch (mech->mechanism) {
        case CKM_AES_ECB:
        case CKM_AES_XTS:
            input_size = 16;
            encr_key = sym_key1;
            decr_key = sym_key2;
            break;
        case CKM_DES_ECB:
        case CKM_DES3_ECB:
            input_size = 8;
            encr_key = sym_key1;
            decr_key = sym_key2;
            break;
        case CKM_RSA_PKCS:
            input_size = 16;
            encr_key = publ_key1;
            decr_key = priv_key2;
            break;
        default:
            testcase_error("Operation not supported by testcase");
            return CKR_FUNCTION_NOT_SUPPORTED;
        }

        rc = funcs->C_EncryptInit(sess1, mech, encr_key);
        if (rc != CKR_OK) {
            testcase_error("C_EncryptInit on slot %lu rc=%s", slot1,
                           p11_get_ckr(rc));
            return rc;
        }

        cipher_size = sizeof(cipher_data);
        rc = funcs->C_Encrypt(sess1, input_data, input_size, cipher_data,
                              &cipher_size);
        if (rc != CKR_OK) {
            testcase_error("C_Encrypt on slot %lu rc=%s", slot1,
                           p11_get_ckr(rc));
            return rc;
        }

        rc = funcs->C_DecryptInit(sess2, mech, decr_key);
        if (rc != CKR_OK) {
            testcase_error("C_DecryptInit on slot %lu rc=%s", slot2,
                           p11_get_ckr(rc));
            return rc;
        }

        output_size = sizeof(output_data);
        rc = funcs->C_Decrypt(sess2, cipher_data, cipher_size, output_data,
                              &output_size);
        if (rc != CKR_OK) {
            testcase_error("C_Decrypt on slot %lu rc=%s", slot2,
                           p11_get_ckr(rc));
            return rc;
        }

        if (output_size != input_size) {
            testcase_error("Decrypted data has different size than original "
                           "data: orig: %lu decr: %lu", input_size,
                           output_size);
            return CKR_FUNCTION_FAILED;
        }
        if (memcmp(input_data, output_data, input_size) != 0) {
            testcase_error("Decrypted data is different than original data");
            return CKR_FUNCTION_FAILED;
        }
    } else if (sign && verify) {
        /* Perform Sign/Verify operation */
        switch (mech->mechanism) {
        case CKM_SHA_1_HMAC:
            sign_key = sym_key2;
            verify_key = sym_key1;
            input_size = 20;
            break;
        case CKM_RSA_PKCS:
        case CKM_ECDSA:
        case CKM_EDDSA:
        case CKM_DSA:
        case CKM_IBM_DILITHIUM:
        case CKM_IBM_ML_DSA:
        case CKM_ML_DSA:
            sign_key = priv_key2;
            verify_key = publ_key1;
            input_size = 20;
            break;
        default:
            testcase_error("Operation not supported by testcase");
            return CKR_FUNCTION_NOT_SUPPORTED;
        }

        rc = funcs->C_SignInit(sess2, mech, sign_key);
        if (rc != CKR_OK) {
            testcase_error("C_SignInit on slot %lu rc=%s", slot2,
                           p11_get_ckr(rc));
            return rc;
        }

        output_size = sizeof(output_data);
        rc = funcs->C_Sign(sess2, input_data, input_size, output_data,
                           &output_size);
        if (rc != CKR_OK) {
            if ((mech->mechanism == CKM_IBM_DILITHIUM ||
                 mech->mechanism == CKM_IBM_ML_DSA ||
                 mech->mechanism == CKM_ML_DSA) &&
                rc == CKR_KEY_SIZE_RANGE) {
                testcase_skip("IBM Dilithium/ML-DSA key form not supported by slot %lu",
                              slot2);
                return CKR_OK;
            }

            testcase_error("C_Sign on slot %lu rc=%s", slot2, p11_get_ckr(rc));
            return rc;
        }

        rc = funcs->C_VerifyInit(sess1, mech, verify_key);
        if (rc != CKR_OK) {
            testcase_error("C_VerifyInit on slot %lu rc=%s", slot1,
                           p11_get_ckr(rc));
            return rc;
        }

        rc = funcs->C_Verify(sess1, input_data, input_size, output_data,
                             output_size);
        if (rc != CKR_OK) {
            testcase_error("C_Verify on slot %lu rc=%s", slot1, p11_get_ckr(rc));
            return rc;
        }
    } else if (derive) {
        /* Perform Derive/KEM operation */
        switch (mech->mechanism) {
        case CKM_IBM_ML_KEM:
            kem_mech.mechanism = mech->mechanism;
            kem_mech.pParameter = &ml_kem_params;
            kem_mech.ulParameterLen = sizeof(ml_kem_params);

            /* Perform encapsulation with public key */
            memset(&ml_kem_params, 0, sizeof(ml_kem_params));
            ml_kem_params.ulVersion = CK_IBM_ML_KEM_VERSION;
            ml_kem_params.mode = CK_IBM_ML_KEM_ENCAPSULATE;
            ml_kem_params.ulCipherLen = sizeof(output_data);
            ml_kem_params.pCipher = output_data;
            ml_kem_params.kdf = CKD_NULL;
            ml_kem_params.pSharedData = NULL;;
            ml_kem_params.ulSharedDataLen = 0;
            ml_kem_params.bPrepend = CK_FALSE;
            ml_kem_params.hSecret = CK_INVALID_HANDLE;

            /* Encapsulation */
            rc = funcs->C_DeriveKey(sess1, &kem_mech, publ_key1, derive_tmpl,
                                    derive_tmpl_len, &key1);
            if (rc != CKR_OK) {
                testcase_error("C_DeriveKey (encapsulation) on slot %lu rc=%s",
                               slot1, p11_get_ckr(rc));
                return rc;
            }
            output_size = ml_kem_params.ulCipherLen;

            /* Perform Decapsulation with private key */
            memset(&ml_kem_params, 0, sizeof(ml_kem_params));
            ml_kem_params.ulVersion = CK_IBM_ML_KEM_VERSION;
            ml_kem_params.mode = CK_IBM_ML_KEM_DECAPSULATE;
            ml_kem_params.ulCipherLen = output_size;
            ml_kem_params.kdf = CKD_NULL;
            ml_kem_params.pCipher = output_data;
            ml_kem_params.pSharedData = NULL;;
            ml_kem_params.ulSharedDataLen = 0;
            ml_kem_params.bPrepend = CK_FALSE;
            ml_kem_params.hSecret = CK_INVALID_HANDLE;

            rc = funcs->C_DeriveKey(sess2, &kem_mech, priv_key2, derive_tmpl,
                                    derive_tmpl_len, &key2);
            if (rc != CKR_OK) {
                testcase_error("C_DeriveKey (decapsulation) on slot %lu rc=%s",
                               slot1, p11_get_ckr(rc));
                funcs->C_DestroyObject(sess1, key1);
                return rc;
            }

            rc = do_perform_operation(&aes_ebc_mech,
                                      slot1, sess1, key1, CK_INVALID_HANDLE,
                                      CK_INVALID_HANDLE,
                                      slot2, sess2, key2, CK_INVALID_HANDLE);
            funcs->C_DestroyObject(sess2, key2);
            if (rc != CKR_OK)
                return rc;
            break;
        case CKM_IBM_ML_KEM_WITH_ECDH:
            /* Generate EC key pairs on both slots */
            rc = generate_EC_KeyPair(sess1, CKM_EC_KEY_PAIR_GEN,
                                     prime256v1, sizeof(prime256v1),
                                     &ec_publ_key1, &ec_priv_key1, CK_FALSE);
            if (rc != CKR_OK) {
                testcase_error("generate_EC_KeyPair on slot %lu rc=%s",
                               slot1, p11_get_ckr(rc));
                return rc;
            }

            rc = funcs->C_GetAttributeValue(sess1, ec_publ_key1,
                                            extr_tmpl1, extr_tmpl1_len);
            if (rc != CKR_OK) {
                testcase_error("C_GetAttributeValue: on slot %lu rc=%s",
                               slot1, p11_get_ckr(rc));
                funcs->C_DestroyObject(sess1, ec_priv_key1);
                funcs->C_DestroyObject(sess1, ec_publ_key1);
                return rc;
            }

            rc = generate_EC_KeyPair(sess2, CKM_EC_KEY_PAIR_GEN,
                                     prime256v1, sizeof(prime256v1),
                                     &ec_publ_key2, &ec_priv_key2, CK_FALSE);
            if (rc != CKR_OK) {
                testcase_error("generate_EC_KeyPair on slot %lu rc=%s",
                               slot2, p11_get_ckr(rc));
                funcs->C_DestroyObject(sess1, ec_priv_key1);
                funcs->C_DestroyObject(sess1, ec_publ_key1);
                return rc;
            }

            rc = funcs->C_GetAttributeValue(sess2, ec_publ_key2,
                                            extr_tmpl2, extr_tmpl2_len);
            if (rc != CKR_OK) {
                testcase_error("C_GetAttributeValue: on slot %lu rc=%s",
                               slot2, p11_get_ckr(rc));
                funcs->C_DestroyObject(sess1, ec_priv_key1);
                funcs->C_DestroyObject(sess1, ec_publ_key1);
                funcs->C_DestroyObject(sess2, ec_priv_key2);
                funcs->C_DestroyObject(sess2, ec_publ_key2);
                return rc;
            }

            kem_mech.mechanism = mech->mechanism;
            kem_mech.pParameter = &ml_kem_ecdh_params;
            kem_mech.ulParameterLen = sizeof(ml_kem_ecdh_params);

            /* Perform encapsulation with public key */
            memset(&ml_kem_ecdh_params, 0, sizeof(ml_kem_ecdh_params));
            ml_kem_ecdh_params.mode = CK_IBM_ML_KEM_ENCAPSULATE;
            ml_kem_ecdh_params.ulCipherLen = sizeof(output_data);
            ml_kem_ecdh_params.pCipher = output_data;
            ml_kem_ecdh_params.kdf = CKD_IBM_HYBRID_SHA256_KDF;
            ml_kem_ecdh_params.pSharedData = NULL;
            ml_kem_ecdh_params.ulSharedDataLen = 0;
            ml_kem_ecdh_params.hECPrivateKey = ec_priv_key1;
            ml_kem_ecdh_params.pPublicData = extr_tmpl2[0].pValue;
            ml_kem_ecdh_params.ulPublicDataLen = extr_tmpl2[0].ulValueLen;

            /* Encapsulation */
            rc = funcs->C_DeriveKey(sess1, &kem_mech, publ_key1, derive_tmpl,
                                    derive_tmpl_len, &key1);
            if (rc != CKR_OK) {
                testcase_error("C_DeriveKey (encapsulation) on slot %lu rc=%s",
                               slot1, p11_get_ckr(rc));
                funcs->C_DestroyObject(sess1, ec_priv_key1);
                funcs->C_DestroyObject(sess1, ec_publ_key1);
                funcs->C_DestroyObject(sess2, ec_priv_key2);
                funcs->C_DestroyObject(sess2, ec_publ_key2);
                return rc;
            }
            output_size = ml_kem_ecdh_params.ulCipherLen;

            /* Perform Decapsulation with private key */
            memset(&ml_kem_ecdh_params, 0, sizeof(ml_kem_ecdh_params));
            ml_kem_ecdh_params.mode = CK_IBM_ML_KEM_DECAPSULATE;
            ml_kem_ecdh_params.ulCipherLen = output_size;
            ml_kem_ecdh_params.pCipher = output_data;
            ml_kem_ecdh_params.kdf = CKD_IBM_HYBRID_SHA256_KDF;
            ml_kem_ecdh_params.pSharedData = NULL;
            ml_kem_ecdh_params.ulSharedDataLen = 0;
            ml_kem_ecdh_params.hECPrivateKey = ec_priv_key2;
            ml_kem_ecdh_params.pPublicData = extr_tmpl1[0].pValue;
            ml_kem_ecdh_params.ulPublicDataLen = extr_tmpl1[0].ulValueLen;

            rc = funcs->C_DeriveKey(sess2, &kem_mech, priv_key2, derive_tmpl,
                                    derive_tmpl_len, &key2);
            if (rc != CKR_OK) {
                testcase_error("C_DeriveKey (decapsulation) on slot %lu rc=%s",
                               slot1, p11_get_ckr(rc));
                funcs->C_DestroyObject(sess1, key1);
                funcs->C_DestroyObject(sess1, ec_priv_key1);
                funcs->C_DestroyObject(sess1, ec_publ_key1);
                funcs->C_DestroyObject(sess2, ec_priv_key2);
                funcs->C_DestroyObject(sess2, ec_publ_key2);
                return rc;
            }

            rc = do_perform_operation(&aes_ebc_mech,
                                      slot1, sess1, key1, CK_INVALID_HANDLE,
                                      CK_INVALID_HANDLE,
                                      slot2, sess2, key2, CK_INVALID_HANDLE);
            funcs->C_DestroyObject(sess2, key2);
            funcs->C_DestroyObject(sess1, ec_priv_key1);
            funcs->C_DestroyObject(sess1, ec_publ_key1);
            funcs->C_DestroyObject(sess2, ec_priv_key2);
            funcs->C_DestroyObject(sess2, ec_publ_key2);
            if (rc != CKR_OK)
                return rc;
            break;

        case CKM_ECDH1_DERIVE:
            if (mech->ulParameterLen != sizeof(CK_ECDH1_DERIVE_PARAMS) ||
                mech->pParameter == NULL) {
                testcase_error("ECDH mechanism param invalid");
                return CKR_MECHANISM_PARAM_INVALID;
            }
            memcpy(&derive_params, mech->pParameter, sizeof(derive_params));

            rc = funcs->C_GetAttributeValue(sess1, publ_key1,
                                            &ec_point_attr, 1);
            if (rc != CKR_OK) {
                testcase_error("C_GetAttributeValue on slot %lu rc=%s", slot1,
                               p11_get_ckr(rc));
                return rc;
            }

            derive_params.kdf = CKD_SHA256_KDF;
            derive_params.pPublicData = ec_point_attr.pValue;
            derive_params.ulPublicDataLen = ec_point_attr.ulValueLen;

            ecdh_mech.mechanism = mech->mechanism;
            ecdh_mech.pParameter = &derive_params;
            ecdh_mech.ulParameterLen = sizeof(derive_params);

            rc = funcs->C_DeriveKey(sess1, &ecdh_mech, priv_key1,
                                    derive_tmpl, derive_tmpl_len, &key1);
            if (rc != CKR_OK) {
                testcase_error("C_DeriveKey on slot %lu rc=%s", slot2,
                               p11_get_ckr(rc));
                return rc;
            }

            rc = funcs->C_DeriveKey(sess2, &ecdh_mech, priv_key2,
                                    derive_tmpl, derive_tmpl_len, &key2);
            if (rc != CKR_OK) {
                testcase_error("C_DeriveKey on slot %lu rc=%s", slot2,
                               p11_get_ckr(rc));
                funcs->C_DestroyObject(sess2, key1);
                return rc;
            }

            rc = do_perform_operation(&aes_ebc_mech,
                                      slot1, sess1, key1, CK_INVALID_HANDLE,
                                      CK_INVALID_HANDLE,
                                      slot2, sess2, key2, CK_INVALID_HANDLE);
            funcs->C_DestroyObject(sess2, key1);
            funcs->C_DestroyObject(sess2, key2);
            if (rc != CKR_OK)
                return rc;
            break;

        case CKM_DH_PKCS_DERIVE: {
            rc = funcs->C_GetAttributeValue(sess1, publ_key1, dh_attrs, 2);
            if (rc != CKR_OK) {
                testcase_error("C_GetAttributeValue on slot %lu rc=%s", slot1,
                               p11_get_ckr(rc));
                return rc;
            }

            dh_mech.mechanism = CKM_DH_PKCS_DERIVE;
            dh_mech.pParameter = dh_attrs[0].pValue;
            dh_mech.ulParameterLen = dh_attrs[0].ulValueLen;

            /*
             * Derive the secret in its full length (the length of the prime),
             * not in the length of the public value. The latter is shorter if
             * the public value has leading zero bytes (it is returned
             * trimmed), which would request a truncated secret.
             */
            dh_secret_len = dh_attrs[1].ulValueLen;

            rc = funcs->C_DeriveKey(sess1, &dh_mech, priv_key1,
                                    dh_derive_tmpl, dh_derive_tmpl_len, &key1);
            if (rc != CKR_OK) {
                testcase_error("C_DeriveKey on slot %lu rc=%s", slot1,
                               p11_get_ckr(rc));
                return rc;
            }

            rc = funcs->C_DeriveKey(sess2, &dh_mech, priv_key2,
                                    dh_derive_tmpl, dh_derive_tmpl_len, &key2);
            if (rc != CKR_OK) {
                testcase_error("C_DeriveKey on slot %lu rc=%s", slot2,
                               p11_get_ckr(rc));
                funcs->C_DestroyObject(sess1, key1);
                return rc;
            }

            rc = do_perform_operation(&sha1_hmac_mech,
                                      slot1, sess1, key1, CK_INVALID_HANDLE,
                                      CK_INVALID_HANDLE,
                                      slot2, sess2, key2, CK_INVALID_HANDLE);
            funcs->C_DestroyObject(sess1, key1);
            funcs->C_DestroyObject(sess2, key2);
            if (rc != CKR_OK)
                return rc;
            break;
        }

        default:
            testcase_error("Operation not supported by testcase");
            return CKR_FUNCTION_NOT_SUPPORTED;
        }
    } else if (encaps && decaps) {
        /* Perform Encaps/Decaps/KEM operation */
        switch (mech->mechanism) {
        case CKM_ML_KEM:
            kem_mech.mechanism = mech->mechanism;
            kem_mech.pParameter = NULL;
            kem_mech.ulParameterLen = 0;

            /* Perform encapsulation with public key */
            output_size = sizeof(output_data);
            rc = funcs3_2->C_EncapsulateKey(sess1, &kem_mech, publ_key1,
                                            derive_tmpl, derive_tmpl_len,
                                            output_data, &output_size, &key1);
            if (rc != CKR_OK) {
                testcase_error("C_EncapsulateKey on slot %lu rc=%s",
                               slot1, p11_get_ckr(rc));
                return rc;
            }

            /* Perform Decapsulation with private key */
            rc = funcs3_2->C_DecapsulateKey(sess2, &kem_mech, priv_key2,
                                            derive_tmpl, derive_tmpl_len,
                                            output_data, output_size, &key2);
            if (rc != CKR_OK) {
                testcase_error("C_DecapsulateKey on slot %lu rc=%s",
                               slot1, p11_get_ckr(rc));
                return rc;
            }

            rc = do_perform_operation(&aes_ebc_mech,
                                      slot1, sess1, key1, CK_INVALID_HANDLE,
                                      CK_INVALID_HANDLE,
                                      slot2, sess2, key2, CK_INVALID_HANDLE);
            funcs->C_DestroyObject(sess2, key2);
            if (rc != CKR_OK)
                return rc;
            break;

        default:
            testcase_error("Operation not supported by testcase");
            return CKR_FUNCTION_NOT_SUPPORTED;
        }
    } else {
        testcase_error("Neither Encrypt/Decrypt, Sign/Verify, nor derive supported");
        return CKR_FUNCTION_NOT_SUPPORTED;
    }

    return CKR_OK;
}

CK_RV do_wrap_key_test(struct wrapped_mech_info *tsuite,
                       CK_MECHANISM *wrap_mech)
{
    CK_RV loc_rc, rc = CKR_OK;
    CK_OBJECT_HANDLE publ_key = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv_key = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE sym_key = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE unwrapped_key = CK_INVALID_HANDLE;
    CK_BYTE *wrapped_key = NULL;
    CK_ULONG wrapped_key_size = 0;
    CK_OBJECT_CLASS key_class;
    CK_KEY_TYPE key_type;
    CK_BBOOL ck_true = CK_TRUE;
    CK_BBOOL derive = CK_FALSE; /* overwritten by C_GetAttributeValue */
    CK_ULONG key_len, unwrapped_keylen;

    CK_ATTRIBUTE unwrap_tmpl[] = {
        {CKA_CLASS, &key_class, sizeof(CK_OBJECT_CLASS)},
        {CKA_KEY_TYPE, &key_type, sizeof(CK_KEY_TYPE)},
        {CKA_DERIVE, &derive, sizeof(derive)},
        {CKA_VALUE_LEN, &key_len, sizeof(CK_ULONG)},
        {0, NULL, 0}
    };
    CK_ULONG unwrap_tmpl_num;
    CK_ATTRIBUTE getattr_tmpl[] = {
        {CKA_VALUE_LEN, &unwrapped_keylen, sizeof(CK_ULONG)}
    };
    char *s = NULL;
    CK_RSA_PKCS_OAEP_PARAMS *oaep;

    testcase_begin("Wrap/Unwrap of %s with %s", tsuite->name,
                   mech_to_str(wrap_mech->mechanism));

    if (!mech_supported(slot_id1, tsuite->wrapped_key_gen_mech.mechanism)) {
        testcase_skip("Slot %u doesn't support %s (0x%x)",
                      (unsigned int)slot_id1,
                      mech_to_str(tsuite->wrapped_key_gen_mech.mechanism),
                      (unsigned int)tsuite->wrapped_key_gen_mech.mechanism);
        goto testcase_cleanup;
    }
    if (!mech_supported(slot_id2, tsuite->wrapped_key_gen_mech.mechanism)) {
        testcase_skip("Slot %u doesn't support %s (0x%x)",
                      (unsigned int)slot_id2,
                      mech_to_str(tsuite->wrapped_key_gen_mech.mechanism),
                      (unsigned int)tsuite->wrapped_key_gen_mech.mechanism);
        goto testcase_cleanup;
    }

    if (!mech_supported(slot_id1, tsuite->operation_mech.mechanism)) {
        testcase_skip("Slot %u doesn't support %s (0x%x)",
                      (unsigned int)slot_id1,
                      mech_to_str(tsuite->operation_mech.mechanism),
                      (unsigned int)tsuite->operation_mech.mechanism);
        goto testcase_cleanup;
    }
    if (!mech_supported(slot_id2, tsuite->operation_mech.mechanism)) {
        testcase_skip("Slot %u doesn't support %s (0x%x)",
                      (unsigned int)slot_id2,
                      mech_to_str(tsuite->operation_mech.mechanism),
                      (unsigned int)tsuite->operation_mech.mechanism);
        goto testcase_cleanup;
    }

    if (is_ep11_token(slot_id2) && wrap_mech->mechanism == CKM_AES_CBC &&
        ((tsuite->wrapped_key_gen_mech.mechanism == CKM_AES_KEY_GEN &&
          tsuite->sym_keylen == 24) ||
         tsuite->wrapped_key_gen_mech.mechanism == CKM_DES3_KEY_GEN)) {
        testcase_skip("EP11 token in slot %lu doesn't support to unwrap "
                       "AES-192 or DES3 keys with CKM_AES_CBC", slot_id2);
        goto testcase_cleanup;
    }

    if (wrap_mech->mechanism == CKM_AES_KEY_WRAP &&
        tsuite->wrapped_key_gen_mech.mechanism == CKM_DES_KEY_GEN) {
        testcase_skip("Mechanism CKM_AES_KEY_WRAP can not wrap DES keys "
                      "(min 16 bytes required)");
        goto testcase_cleanup;
    }

    if (wrap_mech->mechanism == CKM_AES_KEY_WRAP &&
        (tsuite->wrapped_key_gen_mech.mechanism == CKM_GENERIC_SECRET_KEY_GEN ||
         tsuite->wrapped_key_gen_mech.mechanism == CKM_SHA_1_KEY_GEN) &&
        tsuite->sym_keylen < 16) {
        testcase_skip("Mechanism CKM_AES_KEY_WRAP can not wrap generic secret "
                      "keys of size %lu (min 16 bytes required)",
                      tsuite->sym_keylen);
        goto testcase_cleanup;
    }

    /* Generate the to be wrapped key in slot 1 */
    switch (tsuite->wrapped_key_gen_mech.mechanism) {
    case CKM_RSA_PKCS_KEY_PAIR_GEN:
        if (p11_ahex_dump(&s, tsuite->rsa_publ_exp,
                          tsuite->rsa_publ_exp_len) == NULL) {
            testcase_error("p11_ahex_dump() failed");
            rc = CKR_FUNCTION_FAILED;
            goto testcase_cleanup;
        }

        if (tsuite->rsa_modbits > 4096 && !rsa8k) {
            testcase_skip("Tests with modbits='%lu' are not enabled",
                           tsuite->rsa_modbits);
            goto testcase_cleanup;
        }
        if (!keysize_supported(slot_id1, tsuite->wrapped_key_gen_mech.mechanism,
                               tsuite->rsa_modbits)) {
            testcase_skip("Token in slot %lu cannot be used with modbits='%lu'",
                          slot_id1, tsuite->rsa_modbits);
            goto testcase_cleanup;
        }
        if (!keysize_supported(slot_id2, tsuite->wrapped_key_gen_mech.mechanism,
                               tsuite->rsa_modbits)) {
            testcase_skip("Token in slot %lu cannot be used with modbits='%lu'",
                          slot_id2, tsuite->rsa_modbits);
            goto testcase_cleanup;
        }

        if (is_ep11_token(slot_id1) || is_ep11_token(slot_id2)) {
            if (!is_valid_ep11_pubexp(tsuite->rsa_publ_exp,
                                      tsuite->rsa_publ_exp_len)) {
                testcase_skip("EP11 Token in cannot be used with publ_exp.='%s'", s);
                goto testcase_cleanup;
            }
        }
        if (is_cca_token(slot_id1) || is_cca_token(slot_id2)) {
            if (!is_valid_cca_pubexp(tsuite->rsa_publ_exp,
                                     tsuite->rsa_publ_exp_len)) {
                testcase_skip("CCA Token in scannot be used with publ_exp.='%s'", s);
                goto testcase_cleanup;
            }
        }
        if (is_soft_token(slot_id1) || is_soft_token(slot_id2)) {
            if (!is_valid_soft_pubexp(tsuite->rsa_publ_exp,
                                      tsuite->rsa_publ_exp_len)) {
                testcase_skip("Soft Token in scannot be used with publ_exp.='%s'", s);
                goto testcase_cleanup;
            }
        }
        if (is_tpm_token(slot_id1) || is_tpm_token(slot_id2)) {
            if (!is_valid_tpm_pubexp(tsuite->rsa_publ_exp,
                                     tsuite->rsa_publ_exp_len) ||
                !is_valid_tpm_modbits(tsuite->rsa_modbits)) {
                testcase_skip("TPM Token cannot " "be used with publ_exp.='%s'", s);
                goto testcase_cleanup;
            }
        }
        if (is_icsf_token(slot_id1) || is_icsf_token(slot_id2)) {
            if (!is_valid_icsf_pubexp(tsuite->rsa_publ_exp,
                                      tsuite->rsa_publ_exp_len) ||
                tsuite->rsa_modbits < 1024) {
                testcase_skip("ICSF Token cannot be used with publ_exp='%s'.", s);
                goto testcase_cleanup;
            }
        }

        rc = generate_RSA_PKCS_KeyPair(session1, CKM_RSA_PKCS_KEY_PAIR_GEN,
                                       tsuite->rsa_modbits,
                                       tsuite->rsa_publ_exp,
                                       tsuite->rsa_publ_exp_len,
                                       &publ_key, &priv_key);
        break;

    case CKM_AES_KEY_GEN:
    case CKM_AES_XTS_KEY_GEN:
        if ((is_ep11_token(slot_id1) || is_ep11_token(slot_id2) ||
             is_cca_token(slot_id1) || is_cca_token(slot_id2)) &&
            tsuite->wrapped_key_gen_mech.mechanism == CKM_AES_XTS_KEY_GEN) {
            testcase_skip("Skipping as AES XTS is supported only with protected keys");
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        rc = generate_AESKey(session1, tsuite->sym_keylen, CK_TRUE,
                             &tsuite->wrapped_key_gen_mech, &sym_key);
        break;

    case CKM_DES3_KEY_GEN:
    case CKM_DES2_KEY_GEN:
    case CKM_DES_KEY_GEN:
        rc = funcs->C_GenerateKey(session1, &tsuite->wrapped_key_gen_mech,
                                  NULL, 0, &sym_key);
        break;

    case CKM_GENERIC_SECRET_KEY_GEN:
    case CKM_SHA_1_KEY_GEN:
        rc = generate_SecretKey(session1, tsuite->sym_keylen,
                                &tsuite->wrapped_key_gen_mech, &sym_key);
        break;

    case CKM_EC_KEY_PAIR_GEN:
    case CKM_EC_EDWARDS_KEY_PAIR_GEN:
    case CKM_EC_MONTGOMERY_KEY_PAIR_GEN:
        rc = generate_EC_KeyPair(session1,
                                 tsuite->wrapped_key_gen_mech.mechanism,
                                 tsuite->ec_params, tsuite->ec_params_len,
                                 &publ_key, &priv_key,
                                 CK_TRUE); // must be extractable for Wrap/Unwrap
        break;

    case CKM_IBM_DILITHIUM:
        rc = generate_Dilithium_KeyPair(session1, tsuite->pqc_keyform,
                                        &publ_key, &priv_key,
                                        CK_TRUE); // must be extractable for Wrap/Unwrap

        if (rc == CKR_KEY_SIZE_RANGE) {
            testcase_skip("generate to be wrapped key %s with mech %s (%u) in "
                          "slot %lu is not supported",
                          tsuite->name,
                          mech_to_str(tsuite->wrapped_key_gen_mech.mechanism),
                          (unsigned int)tsuite->wrapped_key_gen_mech.mechanism,
                          slot_id1);
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        break;

    case CKM_IBM_ML_DSA_KEY_PAIR_GEN:
        rc = generate_IBM_ML_DSA_KeyPair(session1, tsuite->pqc_keyform,
                                         &publ_key, &priv_key,
                                         CK_TRUE); // must be extractable for Wrap/Unwrap

        if (rc == CKR_KEY_SIZE_RANGE) {
            testcase_skip("generate to be wrapped key %s with mech %s (%u) in "
                          "slot %lu is not supported",
                          tsuite->name,
                          mech_to_str(tsuite->wrapped_key_gen_mech.mechanism),
                          (unsigned int)tsuite->wrapped_key_gen_mech.mechanism,
                          slot_id1);
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        break;

    case CKM_IBM_ML_KEM_KEY_PAIR_GEN:
        rc = generate_IBM_ML_KEM_KeyPair(session1, tsuite->pqc_keyform,
                                         &publ_key, &priv_key,
                                         CK_TRUE); // must be extractable for Wrap/Unwrap

        if (rc == CKR_KEY_SIZE_RANGE) {
            testcase_skip("generate to be wrapped key %s with mech %s (%u) in "
                          "slot %lu is not supported",
                          tsuite->name,
                          mech_to_str(tsuite->wrapped_key_gen_mech.mechanism),
                          (unsigned int)tsuite->wrapped_key_gen_mech.mechanism,
                          slot_id1);
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        break;

    case CKM_ML_DSA_KEY_PAIR_GEN:
        rc = generate_ML_DSA_KeyPair(session1, tsuite->pqc_keyform,
                                     &publ_key, &priv_key,
                                     CK_TRUE); // must be extractable for Wrap/Unwrap

        if (rc == CKR_KEY_SIZE_RANGE) {
            testcase_skip("generate to be wrapped key %s with mech %s (%u) in "
                          "slot %lu is not supported",
                          tsuite->name,
                          mech_to_str(tsuite->wrapped_key_gen_mech.mechanism),
                          (unsigned int)tsuite->wrapped_key_gen_mech.mechanism,
                          slot_id1);
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        break;

    case CKM_ML_KEM_KEY_PAIR_GEN:
        rc = generate_ML_KEM_KeyPair(session1, tsuite->pqc_keyform,
                                     &publ_key, &priv_key,
                                     CK_TRUE); // must be extractable for Wrap/Unwrap

        if (rc == CKR_KEY_SIZE_RANGE) {
            testcase_skip("generate to be wrapped key %s with mech %s (%u) in "
                          "slot %lu is not supported",
                          tsuite->name,
                          mech_to_str(tsuite->wrapped_key_gen_mech.mechanism),
                          (unsigned int)tsuite->wrapped_key_gen_mech.mechanism,
                          slot_id1);
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        break;

    case CKM_DSA_KEY_PAIR_GEN:
        rc = generate_DSA_KeyPair(session1,
                                  tsuite->dsa_prime, tsuite->dsa_prime_len,
                                  tsuite->dsa_subprime, tsuite->dsa_subprime_len,
                                  tsuite->dsa_base, tsuite->dsa_base_len,
                                  &publ_key, &priv_key,
                                  CK_TRUE); // must be extractable for Wrap/Unwrap
        break;

    case CKM_DH_PKCS_KEY_PAIR_GEN:
        /*
         * Use a short private value (256 bits, or 8 bits less than the prime
         * if the prime is smaller). This keeps the private value x always
         * smaller than q = (p - 1) / 2 (for safe primes), as some tokens
         * (e.g. ICSF) reject DH private keys with x >= q (see NIST SP 800-56A
         * R3 5.6.2.1.2). It also keeps it well below the prime length, since
         * EP11 rejects the key generation (CKR_FUNCTION_CANCELED) when
         * CKA_VALUE_BITS is close to the prime length.
         */
        rc = generate_DH_KeyPair(session1,
                                 tsuite->dh_prime, tsuite->dh_prime_len,
                                 tsuite->dh_base, tsuite->dh_base_len,
                                 &publ_key, &priv_key,
                                 CK_TRUE, // must be extractable for Wrap/Unwrap
                                 tsuite->dh_prime_len * 8 - 8 < 256 ?
                                         tsuite->dh_prime_len * 8 - 8 : 256);
        break;

    default:
        testcase_error("Testcase does not support %s (%u)",
                       mech_to_str(tsuite->wrapped_key_gen_mech.mechanism),
                       (unsigned int)tsuite->wrapped_key_gen_mech.mechanism);
        goto testcase_cleanup;
    }

    if (rc != CKR_OK) {
        if (rc == CKR_POLICY_VIOLATION) {
            testcase_skip("generate to be wrapped key with mech %s (%u) in slot "
                          "%lu is not allowed by policy",
                          mech_to_str(tsuite->wrapped_key_gen_mech.mechanism),
                          (unsigned int)tsuite->wrapped_key_gen_mech.mechanism,
                          slot_id1);
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        if (rc == CKR_KEY_SIZE_RANGE || rc == CKR_CURVE_NOT_SUPPORTED) {
            testcase_skip("generate to be wrapped key of the key size with "
                          "mech %s (%u) in slot %lu is not supported",
                          mech_to_str(tsuite->wrapped_key_gen_mech.mechanism),
                          (unsigned int)tsuite->wrapped_key_gen_mech.mechanism,
                          slot_id1);
            rc = CKR_OK;
            goto testcase_cleanup;
        }

        testcase_error("generate to be wrapped key with mech %s (%u) in slot "
                       "%lu failed, rc=%s",
                       mech_to_str(tsuite->wrapped_key_gen_mech.mechanism),
                       (unsigned int)tsuite->wrapped_key_gen_mech.mechanism,
                       slot_id1, p11_get_ckr(rc));
        goto testcase_cleanup;
    }

    /* Test the key with a crypto operation on slot 1 */
    rc = do_perform_operation(&tsuite->operation_mech,
                              slot_id1, session1, sym_key, publ_key, priv_key,
                              slot_id1, session1, sym_key, priv_key);
    if (rc != CKR_OK)
        goto testcase_cleanup;

    /* Wrap the key on slot 1 */
do_wrap:
    rc = funcs->C_WrapKey(session1, wrap_mech,
                          sym_wrap_key1 != CK_INVALID_HANDLE ?
                                        sym_wrap_key1 : publ_wrap_key1,
                          sym_key != CK_INVALID_HANDLE ? sym_key : priv_key,
                          wrapped_key, &wrapped_key_size);
    if (rc != CKR_OK) {
        if (rc == CKR_KEY_NOT_WRAPPABLE ||
            rc == CKR_WRAPPING_KEY_TYPE_INCONSISTENT) {
            testcase_skip("Key not wrappable");
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        if (rc == CKR_KEY_SIZE_RANGE || rc == CKR_WRAPPING_KEY_SIZE_RANGE) {
            testcase_skip("Key size not supported");
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        if (rc == CKR_MECHANISM_PARAM_INVALID &&
            wrap_mech->mechanism == CKM_RSA_PKCS_OAEP) {
            oaep = (CK_RSA_PKCS_OAEP_PARAMS *)wrap_mech->pParameter;
            if (is_cca_token(slot_id1) &&
                oaep->source == CKZ_DATA_SPECIFIED) {
                testcase_skip("CCA does not support RSA OAEP with source data");
                rc = CKR_OK;
                goto testcase_cleanup;
            }
            if (is_cca_token(slot_id1) &&
                oaep->hashAlg != CKM_SHA_1 &&
                oaep->hashAlg != CKM_SHA256) {
                testcase_skip("CCA does not support RSA OAEP with a hash other "
                              "than SHA1 or SHA256");
                rc = CKR_OK;
                goto testcase_cleanup;
            }
            if (is_ep11_token(slot_id1) && oaep->hashAlg != CKM_SHA_1 &&
                oaep->mgf != CKG_MGF1_SHA1) {
                testcase_skip("EP11 may not support RSA OAEP with a hash other "
                              "than SHA1 on older firmware levels");
                rc = CKR_OK;
                goto testcase_cleanup;
            }
        }
        if (rc == CKR_ARGUMENTS_BAD) {
            if (is_ep11_token(slot_id1) &&
                publ_wrap_key1 != CK_INVALID_HANDLE &&
                (wrap_mech->mechanism == CKM_RSA_PKCS ||
                 wrap_mech->mechanism == CKM_RSA_PKCS_OAEP)) {
                testcase_skip("EP11 does not support to wrap asymmetric keys "
                              "with RSA");
                rc = CKR_OK;
                goto testcase_cleanup;
            }
        }

        testcase_error("wrap with mech %s (%u) in slot %lu failed, rc=%s",
                       mech_to_str(wrap_mech->mechanism),
                       (unsigned int)wrap_mech->mechanism,
                       slot_id1, p11_get_ckr(rc));
        goto testcase_cleanup;
    }

    if (wrapped_key == NULL) {
        wrapped_key = malloc(wrapped_key_size);
        if (wrapped_key == NULL) {
            testcase_error("Failed to allocate a buffer of size %lu.",
                           wrapped_key_size);
            goto testcase_cleanup;
        }
        goto do_wrap;
    }

    /* Get class and key type from original key */
    switch (tsuite->wrapped_key_gen_mech.mechanism) {
    case CKM_AES_KEY_GEN:
    case CKM_AES_XTS_KEY_GEN:
    case CKM_GENERIC_SECRET_KEY_GEN:
    case CKM_SHA_1_KEY_GEN:
        unwrap_tmpl_num = 4;
        break;
   default:
        unwrap_tmpl_num = 3;
        break;
    }

    rc = funcs->C_GetAttributeValue(session1, sym_key != CK_INVALID_HANDLE ?
                                                        sym_key : priv_key,
                                    unwrap_tmpl, unwrap_tmpl_num);
    if (rc != CKR_OK) {
        testcase_error("C_GetAttributeValue() on slot %lu, rc=%s.", slot_id1,
                       p11_get_ckr(rc));
        goto testcase_cleanup;
    }

    switch (wrap_mech->mechanism) {
    case CKM_RSA_X_509:
    case CKM_AES_ECB:
    case CKM_AES_CBC:
    case CKM_DES_ECB:
    case CKM_DES_CBC:
    case CKM_DES3_ECB:
    case CKM_DES3_CBC:
        break;
    default:
        unwrap_tmpl_num = 3;
        break;
    }

    if (tsuite->operation_mech.mechanism == CKM_DH_PKCS_DERIVE) {
        /* DH private key needs CKA_DERIVE=TRUE in unwrap template */
        derive = CK_TRUE;
    }
    if (tsuite->operation_mech.mechanism == CKM_IBM_ML_KEM ||
        tsuite->operation_mech.mechanism == CKM_IBM_ML_KEM_WITH_ECDH) {
        /* KEM needs CKA_DERIVE=TRUE in unwrap template */
        unwrap_tmpl[unwrap_tmpl_num].type = CKA_DERIVE;
        unwrap_tmpl[unwrap_tmpl_num].pValue = &ck_true;
        unwrap_tmpl[unwrap_tmpl_num].ulValueLen = sizeof(ck_true);
        unwrap_tmpl_num++;
    }
    if (tsuite->operation_mech.mechanism == CKM_ML_KEM) {
        /* KEM needs CKA_DECAPSULATE=TRUE in unwrap template */
        unwrap_tmpl[unwrap_tmpl_num].type = CKA_DECAPSULATE;
        unwrap_tmpl[unwrap_tmpl_num].pValue = &ck_true;
        unwrap_tmpl[unwrap_tmpl_num].ulValueLen = sizeof(ck_true);
        unwrap_tmpl_num++;
    }

    /* Unwrap the key on slot 2 */
    rc = funcs->C_UnwrapKey(session2, wrap_mech,
                            sym_wrap_key2 != CK_INVALID_HANDLE ?
                                                sym_wrap_key2 : priv_wrap_key2,
                            wrapped_key, wrapped_key_size, unwrap_tmpl,
                            unwrap_tmpl_num, &unwrapped_key);
    if (rc != CKR_OK) {
        if (rc == CKR_KEY_NOT_WRAPPABLE || rc == CKR_WRAPPED_KEY_INVALID ||
            rc == CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT) {
            testcase_skip("Key not (un-)wrappable");
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        if (rc == CKR_KEY_SIZE_RANGE || rc == CKR_UNWRAPPING_KEY_SIZE_RANGE) {
            testcase_skip("Key size not supported");
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        if (rc == CKR_MECHANISM_PARAM_INVALID &&
            wrap_mech->mechanism == CKM_RSA_PKCS_OAEP) {
            oaep = (CK_RSA_PKCS_OAEP_PARAMS *)wrap_mech->pParameter;
            if (is_cca_token(slot_id2) &&
                oaep->source == CKZ_DATA_SPECIFIED) {
                testcase_skip("CCA does not support RSA OAEP with source data");
                rc = CKR_OK;
                goto testcase_cleanup;
            }
            if (is_cca_token(slot_id2) &&
                oaep->hashAlg != CKM_SHA_1 &&
                oaep->hashAlg != CKM_SHA256) {
                testcase_skip("CCA does not support RSA OAEP with a hash other "
                              "than SHA1 or SHA256");
                rc = CKR_OK;
                goto testcase_cleanup;
            }
            if (is_ep11_token(slot_id2) && oaep->hashAlg != CKM_SHA_1 &&
                oaep->mgf != CKG_MGF1_SHA1) {
                testcase_skip("EP11 may not support RSA OAEP with a hash other "
                              "than SHA1 on older firmware levels");
                rc = CKR_OK;
                goto testcase_cleanup;
            }
        }
        if ((rc == CKR_MECHANISM_INVALID || rc == CKR_KEY_TYPE_INCONSISTENT) &&
            is_ep11_token(slot_id2) && wrap_mech->mechanism == CKM_DES3_CBC &&
            (key_type == CKK_EC || key_type == CKK_RSA ||
             key_type == CKK_DSA || key_type == CKK_DH ||
             key_type == CKK_IBM_PQC_DILITHIUM || key_type == CKK_IBM_ML_DSA ||
             key_type == CKK_IBM_ML_KEM || key_type == CKK_ML_DSA ||
             key_type == CKK_ML_KEM)) {
            testcase_skip("EP11 does not support unwrap of EC, RSA, DSA, DH, "
                          "or PQC keys with DES3 CBC");
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        if (rc == CKR_ENCRYPTED_DATA_INVALID && is_ep11_token(slot_id2) &&
            (key_type == CKK_IBM_PQC_DILITHIUM ||
             key_type == CKK_IBM_PQC_KYBER ||
             key_type == CKK_IBM_ML_DSA ||
             key_type == CKK_IBM_ML_KEM ||
             key_type == CKK_ML_DSA ||
             key_type == CKK_ML_KEM)) {
            testcase_skip("EP11 does not supported the PQC variant");
            rc = CKR_OK;
            goto testcase_cleanup;
        }

        testcase_error("unwrap with mech %s (%u) in slot %lu failed, rc=%s",
                       mech_to_str(wrap_mech->mechanism),
                       (unsigned int)wrap_mech->mechanism,
                       slot_id2, p11_get_ckr(rc));
        goto testcase_cleanup;
    }

    if (key_type == CKK_AES || key_type == CKK_AES_XTS ||
        key_type == CKK_GENERIC_SECRET || key_type == CKK_SHA_1_HMAC) {
        /* Check if the unwrapped key has the desired key length */
        rc = funcs->C_GetAttributeValue(session2, unwrapped_key,
                                        getattr_tmpl, 1);
        if (rc != CKR_OK) {
            testcase_error("C_GetAttributeValue() on slot %lu, rc=%s.", slot_id2,
                           p11_get_ckr(rc));
            goto testcase_cleanup;
        }

        if (unwrapped_keylen != key_len) {
            testcase_error("Unwrapped key size (%lu) differers from original "
                           "(%lu)", unwrapped_keylen, key_len);
            rc = CKR_UNWRAPPING_KEY_SIZE_RANGE;
            goto testcase_cleanup;
        }
    }

    /* Test the unwrapped key with a crypto operation on slot 2 */
    rc = do_perform_operation(&tsuite->operation_mech,
                              slot_id1, session1, sym_key, publ_key, priv_key,
                              slot_id2, session2, unwrapped_key,
                              unwrapped_key);
    if (rc != CKR_OK)
        goto testcase_cleanup;

    testcase_new_assertion();
    testcase_pass("Wrap/Unwrap of %s with %s", tsuite->name,
                  mech_to_str(wrap_mech->mechanism));

testcase_cleanup:
    if (sym_key != CK_INVALID_HANDLE) {
        loc_rc = funcs->C_DestroyObject(session1, sym_key);
        if (loc_rc != CKR_OK)
            testcase_error("C_DestroyObject(), rc=%s.", p11_get_ckr(loc_rc));
    }
    if (publ_key != CK_INVALID_HANDLE) {
        loc_rc = funcs->C_DestroyObject(session1, publ_key);
        if (loc_rc != CKR_OK)
            testcase_error("C_DestroyObject(), rc=%s.", p11_get_ckr(loc_rc));
    }
    if (priv_key != CK_INVALID_HANDLE) {
        loc_rc = funcs->C_DestroyObject(session1, priv_key);
        if (loc_rc != CKR_OK)
            testcase_error("C_DestroyObject(), rc=%s.", p11_get_ckr(loc_rc));
    }
    if (unwrapped_key != CK_INVALID_HANDLE) {
        loc_rc = funcs->C_DestroyObject(session2, unwrapped_key);
        if (loc_rc != CKR_OK)
            testcase_error("C_DestroyObject(), rc=%s.", p11_get_ckr(loc_rc));
    }
    if (wrapped_key != NULL)
        free(wrapped_key);

    if (s != NULL)
        free(s);

    if (rc != CKR_OK)
        testcase_fail("Wrap/Unwrap of %s with %s", tsuite->name,
                      mech_to_str(wrap_mech->mechanism));

    return rc;
}

CK_RV do_wrapping_test(struct wrapping_mech_info *tsuite)
{
    CK_RV loc_rc, rc = CKR_OK;
    CK_ULONG i;
    char *s = NULL;
    CK_BYTE modulus[OPENSSL_RSA_MAX_MODULUS_BITS / 8];
    CK_BYTE publ_exp[16];
    CK_BYTE key[64];
    CK_ULONG key_size = 0;
    CK_BYTE value[64];
    CK_BYTE ec_params[50];
    CK_BYTE ec_point[500];
    CK_ATTRIBUTE rsa_publ_tmpl[] = {
        {CKA_MODULUS, modulus, sizeof(modulus) },
        {CKA_PUBLIC_EXPONENT, publ_exp, sizeof(publ_exp) },
    };
    CK_ATTRIBUTE ec_publ_tmpl[] = {
        {CKA_EC_PARAMS, ec_params, sizeof(ec_params) },
        {CKA_EC_POINT, ec_point, sizeof(ec_point) },
    };
    CK_ATTRIBUTE sym_tmpl[] = {
        {CKA_VALUE, value, sizeof(value) },
    };

    testsuite_begin("%s", tsuite->name);

    if (!mech_supported(slot_id1, tsuite->wrapping_key_gen_mech.mechanism)) {
        testsuite_skip(NUM_WRAPPED_KEY_TESTS, "Slot %u doesn't support %s (0x%x)",
                       (unsigned int)slot_id1,
                       mech_to_str(tsuite->wrapping_key_gen_mech.mechanism),
                       (unsigned int)tsuite->wrapping_key_gen_mech.mechanism);
        goto testcase_cleanup;
    }

    if (!mech_supported(slot_id2, tsuite->wrapping_key_gen_mech.mechanism)) {
        testsuite_skip(NUM_WRAPPED_KEY_TESTS, "Slot %u doesn't support %s (0x%x)",
                       (unsigned int)slot_id2,
                       mech_to_str(tsuite->wrapping_key_gen_mech.mechanism),
                       (unsigned int)tsuite->wrapping_key_gen_mech.mechanism);
        goto testcase_cleanup;
    }

    if (!mech_supported(slot_id1, tsuite->wrapping_mech.mechanism)) {
        testsuite_skip(NUM_WRAPPED_KEY_TESTS, "Slot %u doesn't support %s (0x%x)",
                       (unsigned int)slot_id1,
                       mech_to_str(tsuite->wrapping_mech.mechanism),
                       (unsigned int)tsuite->wrapping_mech.mechanism);
        goto testcase_cleanup;
    }
    if (!wrap_supported(slot_id1, tsuite->wrapping_mech)) {
        testsuite_skip(NUM_WRAPPED_KEY_TESTS, "Slot %u doesn't support key "
                       "wrapping with %s (0x%x)", (unsigned int)slot_id1,
                       mech_to_str(tsuite->wrapping_mech.mechanism),
                       (unsigned int)tsuite->wrapping_mech.mechanism);
        goto testcase_cleanup;
    }

    if (!mech_supported(slot_id2, tsuite->wrapping_mech.mechanism)) {
        testsuite_skip(NUM_WRAPPED_KEY_TESTS, "Slot %u doesn't support %s (0x%x)",
                       (unsigned int)slot_id2,
                       mech_to_str(tsuite->wrapping_mech.mechanism),
                       (unsigned int)tsuite->wrapping_mech.mechanism);
        goto testcase_cleanup;
    }
    if (!unwrap_supported(slot_id2, tsuite->wrapping_mech)) {
        testsuite_skip(NUM_WRAPPED_KEY_TESTS, "Slot %u doesn't support key "
                       "wrapping with %s (0x%x)", (unsigned int)slot_id2,
                       mech_to_str(tsuite->wrapping_mech.mechanism),
                       (unsigned int)tsuite->wrapping_mech.mechanism);
        goto testcase_cleanup;
    }

    /*
     * Generate the wrapping key in slot 2.
     * For symmetric wrapping keys, generate the key from a random clear key
     * value, to be able to import the same key in the other token.
     * For RSA wrapping keys, the public key can be extracted and imported in
     * the other token.
     */
    switch (tsuite->wrapping_key_gen_mech.mechanism) {
    case CKM_RSA_PKCS_KEY_PAIR_GEN:
        if (p11_ahex_dump(&s, tsuite->rsa_publ_exp,
                          tsuite->rsa_publ_exp_len) == NULL) {
            testcase_error("p11_ahex_dump() failed");
            rc = CKR_FUNCTION_FAILED;
            goto testcase_cleanup;
        }

        if (tsuite->rsa_modbits > 4096 && !rsa8k) {
            testcase_skip("Tests with modbits='%lu' are not enabled",
                           tsuite->rsa_modbits);
            goto testcase_cleanup;
        }
        if (!keysize_supported(slot_id1,
                               tsuite->wrapping_key_gen_mech.mechanism,
                               tsuite->rsa_modbits)) {
            testcase_skip("Token in slot %lu cannot be used with modbits='%lu'",
                          slot_id1, tsuite->rsa_modbits);
            goto testcase_cleanup;
        }
        if (!keysize_supported(slot_id2,
                               tsuite->wrapping_key_gen_mech.mechanism,
                               tsuite->rsa_modbits)) {
            testcase_skip("Token in slot %lu cannot be used with modbits='%lu'",
                          slot_id2, tsuite->rsa_modbits);
            goto testcase_cleanup;
        }

        if (is_ep11_token(slot_id1) || is_ep11_token(slot_id2)) {
            if (!is_valid_ep11_pubexp(tsuite->rsa_publ_exp,
                                      tsuite->rsa_publ_exp_len)) {
                testcase_skip("EP11 Token in cannot be used with publ_exp.='%s'", s);
                goto testcase_cleanup;
            }
        }
        if (is_cca_token(slot_id1) || is_cca_token(slot_id2)) {
            if (!is_valid_cca_pubexp(tsuite->rsa_publ_exp,
                                     tsuite->rsa_publ_exp_len)) {
                testcase_skip("CCA Token in scannot be used with publ_exp.='%s'", s);
                goto testcase_cleanup;
            }
        }
        if (is_soft_token(slot_id1) || is_soft_token(slot_id2)) {
            if (!is_valid_soft_pubexp(tsuite->rsa_publ_exp,
                                      tsuite->rsa_publ_exp_len)) {
                testcase_skip("Soft Token in scannot be used with publ_exp.='%s'", s);
                goto testcase_cleanup;
            }
        }
        if (is_tpm_token(slot_id1) || is_tpm_token(slot_id2)) {
            if (!is_valid_tpm_pubexp(tsuite->rsa_publ_exp,
                                     tsuite->rsa_publ_exp_len) ||
                !is_valid_tpm_modbits(tsuite->rsa_modbits)) {
                testcase_skip("TPM Token cannot " "be used with publ_exp.='%s'", s);
                goto testcase_cleanup;
            }
        }
        if (is_icsf_token(slot_id1) || is_icsf_token(slot_id2)) {
            if (!is_valid_icsf_pubexp(tsuite->rsa_publ_exp,
                                      tsuite->rsa_publ_exp_len) ||
                tsuite->rsa_modbits < 1024) {
                testcase_skip("ICSF Token cannot be used with publ_exp='%s'.", s);
                goto testcase_cleanup;
            }
        }
        rc = generate_RSA_PKCS_KeyPair(session2, CKM_RSA_PKCS_KEY_PAIR_GEN,
                                       tsuite->rsa_modbits,
                                       tsuite->rsa_publ_exp,
                                       tsuite->rsa_publ_exp_len,
                                       &publ_wrap_key2, &priv_wrap_key2);
        break;

    case CKM_EC_KEY_PAIR_GEN:
        rc = generate_EC_KeyPair(session2, CKM_EC_KEY_PAIR_GEN,
                                 tsuite->ec_parms, tsuite->ec_parms_len,
                                 &publ_wrap_key2, &priv_wrap_key2,
                                 FALSE);
        break;

    case CKM_EC_EDWARDS_KEY_PAIR_GEN:
        rc = generate_EC_KeyPair(session2, CKM_EC_EDWARDS_KEY_PAIR_GEN,
                                 tsuite->ec_parms, tsuite->ec_parms_len,
                                 &publ_wrap_key2, &priv_wrap_key2,
                                 FALSE);
        break;

    case CKM_EC_MONTGOMERY_KEY_PAIR_GEN:
        rc = generate_EC_KeyPair(session2, CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
                                 tsuite->ec_parms, tsuite->ec_parms_len,
                                 &publ_wrap_key2, &priv_wrap_key2,
                                 FALSE);
        break;

    case CKM_AES_KEY_GEN:
        key_size = tsuite->sym_keylen;
        rc = funcs->C_GenerateRandom(session2, key, key_size);
        if (rc != CKR_OK) {
            testcase_error("C_GenerateRandom(), rc=%s.", p11_get_ckr(rc));
            goto testcase_cleanup;
        }

        rc = create_AESKey(session2, CK_TRUE, key, key_size, CKK_AES,
                           &sym_wrap_key2);
        if (rc == CKR_POLICY_VIOLATION) {
            testcase_skip("AES key import is not allowed by policy");
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        break;

    case CKM_AES_XTS_KEY_GEN:
        key_size = tsuite->sym_keylen;
        rc = funcs->C_GenerateRandom(session2, key, key_size);
        if (rc != CKR_OK) {
            testcase_error("C_GenerateRandom(), rc=%s.", p11_get_ckr(rc));
            goto testcase_cleanup;
        }

        rc = create_AESKey(session2, CK_TRUE, key, key_size, CKK_AES_XTS,
                           &sym_wrap_key2);
        if (rc == CKR_POLICY_VIOLATION) {
            testcase_skip("AES-XTS key import is not allowed by policy");
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        break;

    case CKM_DES3_KEY_GEN:
        key_size = 24;
        rc = funcs->C_GenerateRandom(session2, key, key_size);
        if (rc != CKR_OK) {
            testcase_error("C_GenerateRandom(), rc=%s.", p11_get_ckr(rc));
            goto testcase_cleanup;
        }

        rc = create_DES3Key(session2, key, key_size, &sym_wrap_key2);
        break;

    case CKM_DES2_KEY_GEN:
        key_size = 16;
        rc = funcs->C_GenerateRandom(session2, key, key_size);
        if (rc != CKR_OK) {
            testcase_error("C_GenerateRandom(), rc=%s.", p11_get_ckr(rc));
            goto testcase_cleanup;
        }

        rc = create_DES2Key(session2, key, key_size, &sym_wrap_key2);
        break;

    case CKM_DES_KEY_GEN:
        key_size = 8;
        rc = funcs->C_GenerateRandom(session2, key, key_size);
        if (rc != CKR_OK) {
            testcase_error("C_GenerateRandom(), rc=%s.", p11_get_ckr(rc));
            goto testcase_cleanup;
        }

        rc = create_DESKey(session2, key, key_size, &sym_wrap_key2);
        break;

    default:
        testcase_error("Testcase does not support %s (%u)",
                       mech_to_str(tsuite->wrapping_key_gen_mech.mechanism),
                       (unsigned int)tsuite->wrapping_key_gen_mech.mechanism);
        goto testcase_cleanup;
    }

    if (rc != CKR_OK) {
        if (rc == CKR_POLICY_VIOLATION) {
            testcase_skip("generate wrapping key with mech %s (%u) in slot %lu "
                          "is not allowed by policy",
                          mech_to_str(tsuite->wrapping_key_gen_mech.mechanism),
                          (unsigned int)tsuite->wrapping_key_gen_mech.mechanism,
                          slot_id2);
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        if (rc == CKR_KEY_SIZE_RANGE || rc == CKR_CURVE_NOT_SUPPORTED) {
            testcase_skip("generate wrapping key of the key size with mech %s "
                          "(%u) in slot %lu is not supported",
                          mech_to_str(tsuite->wrapping_key_gen_mech.mechanism),
                          (unsigned int)tsuite->wrapping_key_gen_mech.mechanism,
                          slot_id2);
            rc = CKR_OK;
            goto testcase_cleanup;
        }

        testcase_error("generate wrapping key with mech %s (%u) in slot %lu "
                       "failed, rc=%s",
                       mech_to_str(tsuite->wrapping_key_gen_mech.mechanism),
                       (unsigned int)tsuite->wrapping_key_gen_mech.mechanism,
                       slot_id2, p11_get_ckr(rc));
        goto testcase_cleanup;
    }

    /* Import the wrapping key into slot 1 */
    switch (tsuite->wrapping_key_gen_mech.mechanism) {
    case CKM_RSA_PKCS_KEY_PAIR_GEN:
        rc = funcs->C_GetAttributeValue(session2, publ_wrap_key2,
                                        rsa_publ_tmpl, 2);
        if (rc != CKR_OK) {
            testcase_error("C_GetAttributeValue(), rc=%s.", p11_get_ckr(rc));
            goto testcase_cleanup;
        }

        rc = create_RSAPublicKey(session1, rsa_publ_tmpl[0].pValue,
                                 rsa_publ_tmpl[1].pValue,
                                 rsa_publ_tmpl[0].ulValueLen,
                                 rsa_publ_tmpl[1].ulValueLen, &publ_wrap_key1);
        break;

    case CKM_AES_KEY_GEN:
        memcpy(sym_tmpl[0].pValue, key, key_size);
        sym_tmpl[0].ulValueLen = key_size;

        rc = create_AESKey(session1, CK_TRUE, sym_tmpl[0].pValue, sym_tmpl[0].ulValueLen,
                           CKK_AES, &sym_wrap_key1);
        break;

    case CKM_AES_XTS_KEY_GEN:
        memcpy(sym_tmpl[0].pValue, key, key_size);
        sym_tmpl[0].ulValueLen = key_size;

        rc = create_AESKey(session1, CK_TRUE, sym_tmpl[0].pValue, sym_tmpl[0].ulValueLen,
                           CKK_AES_XTS, &sym_wrap_key1);
        break;

    case CKM_DES3_KEY_GEN:
        memcpy(sym_tmpl[0].pValue, key, key_size);
        sym_tmpl[0].ulValueLen = key_size;

        rc = create_DES3Key(session1, sym_tmpl[0].pValue,
                            sym_tmpl[0].ulValueLen, &sym_wrap_key1);
        break;

    case CKM_DES2_KEY_GEN:
        memcpy(sym_tmpl[0].pValue, key, key_size);
        sym_tmpl[0].ulValueLen = key_size;

        rc = create_DES2Key(session1, sym_tmpl[0].pValue,
                            sym_tmpl[0].ulValueLen, &sym_wrap_key1);
        break;

    case CKM_DES_KEY_GEN:
        memcpy(sym_tmpl[0].pValue, key, key_size);
        sym_tmpl[0].ulValueLen = key_size;

        rc = create_DESKey(session1, sym_tmpl[0].pValue, sym_tmpl[0].ulValueLen,
                           &sym_wrap_key1);
        break;

    case CKM_EC_KEY_PAIR_GEN:
        rc = funcs->C_GetAttributeValue(session2, publ_wrap_key2,
                                        ec_publ_tmpl, 2);
        if (rc != CKR_OK) {
            testcase_error("C_GetAttributeValue(), rc=%s.", p11_get_ckr(rc));
            goto testcase_cleanup;
        }
        rc = create_ECPublicKey(session1, CKK_EC, ec_publ_tmpl[0].pValue,
                                ec_publ_tmpl[0].ulValueLen,
                                ec_publ_tmpl[1].pValue,
                                ec_publ_tmpl[1].ulValueLen, &publ_wrap_key1,
                                FALSE);
        break;

    case CKM_EC_EDWARDS_KEY_PAIR_GEN:
        rc = funcs->C_GetAttributeValue(session2, publ_wrap_key2,
                                        ec_publ_tmpl, 2);
        if (rc != CKR_OK) {
            testcase_error("C_GetAttributeValue(), rc=%s.", p11_get_ckr(rc));
            goto testcase_cleanup;
        }
        rc = create_ECPublicKey(session1, CKK_EC_EDWARDS,
                                ec_publ_tmpl[0].pValue,
                                ec_publ_tmpl[0].ulValueLen,
                                ec_publ_tmpl[1].pValue,
                                ec_publ_tmpl[1].ulValueLen, &publ_wrap_key1,
                                FALSE);
        break;

    case CKM_EC_MONTGOMERY_KEY_PAIR_GEN:
        rc = funcs->C_GetAttributeValue(session2, publ_wrap_key2,
                                        ec_publ_tmpl, 2);
        if (rc != CKR_OK) {
            testcase_error("C_GetAttributeValue(), rc=%s.", p11_get_ckr(rc));
            goto testcase_cleanup;
        }
        rc = create_ECPublicKey(session1, CKK_EC_MONTGOMERY,
                                ec_publ_tmpl[0].pValue,
                                ec_publ_tmpl[0].ulValueLen,
                                ec_publ_tmpl[1].pValue,
                                ec_publ_tmpl[1].ulValueLen, &publ_wrap_key1,
                                FALSE);
        break;

    default:
        testcase_error("Testcase does not support %s (%u)",
                       mech_to_str(tsuite->wrapping_key_gen_mech.mechanism),
                       (unsigned int)tsuite->wrapping_key_gen_mech.mechanism);
        goto testcase_cleanup;
    }

    if (rc != CKR_OK) {
        if (rc == CKR_POLICY_VIOLATION) {
            testcase_skip("import wrapping key in slot %lu is not allowed by policy",
                          slot_id1);
            rc = CKR_OK;
            goto testcase_cleanup;
        }
        if (rc == CKR_KEY_SIZE_RANGE) {
            testcase_skip("import wrapping key size is not supported in slot %lu",
                          slot_id1);
            rc = CKR_OK;
            goto testcase_cleanup;
        }

        testcase_error("import wrapping key in slot %lu failed, rc=%s",
                       slot_id1, p11_get_ckr(rc));
        goto testcase_cleanup;
    }

    /* Wrap/unwrap different keys with this wrapping key */
    for (i = 0; i< NUM_WRAPPED_KEY_TESTS; i++) {
        /* Some combinations can not work due to size restrictions */
        if (wrapped_key_tests[i].wrapped_key_gen_mech.mechanism == CKM_AES_XTS_KEY_GEN &&
            ((tsuite->wrapping_mech.mechanism == CKM_RSA_PKCS &&
              tsuite->rsa_modbits <= 512) ||
             (tsuite->wrapping_mech.mechanism == CKM_RSA_PKCS_OAEP &&
              tsuite->rsa_modbits <= 1024)))
                continue;

        if (wrapped_key_tests[i].wrapped_key_gen_mech.mechanism == CKM_DES_KEY_GEN &&
            tsuite->wrapping_mech.mechanism == CKM_AES_XTS)
            continue;

        rc = do_wrap_key_test(&wrapped_key_tests[i], &tsuite->wrapping_mech);
        if (rc != CKR_OK)
            break;
    }

testcase_cleanup:
    if (sym_wrap_key1 != CK_INVALID_HANDLE) {
        loc_rc = funcs->C_DestroyObject(session1, sym_wrap_key1);
        if (loc_rc != CKR_OK)
            testcase_error("C_DestroyObject(), rc=%s.", p11_get_ckr(loc_rc));
    }
    sym_wrap_key1 = CK_INVALID_HANDLE;
    if (sym_wrap_key2 != CK_INVALID_HANDLE) {
        loc_rc = funcs->C_DestroyObject(session2, sym_wrap_key2);
        if (loc_rc != CKR_OK)
            testcase_error("C_DestroyObject(), rc=%s.", p11_get_ckr(loc_rc));
    }
    sym_wrap_key2 = CK_INVALID_HANDLE;
    if (publ_wrap_key1 != CK_INVALID_HANDLE) {
        loc_rc = funcs->C_DestroyObject(session1, publ_wrap_key1);
        if (loc_rc != CKR_OK)
            testcase_error("C_DestroyObject(), rc=%s.", p11_get_ckr(loc_rc));
    }
    publ_wrap_key1 = CK_INVALID_HANDLE;
    if (publ_wrap_key2 != CK_INVALID_HANDLE) {
        loc_rc = funcs->C_DestroyObject(session2, publ_wrap_key2);
        if (loc_rc != CKR_OK)
            testcase_error("C_DestroyObject(), rc=%s.", p11_get_ckr(loc_rc));
    }
    publ_wrap_key2 = CK_INVALID_HANDLE;
    if (priv_wrap_key2 != CK_INVALID_HANDLE) {
        loc_rc = funcs->C_DestroyObject(session2, priv_wrap_key2);
        if (loc_rc != CKR_OK)
            testcase_error("C_DestroyObject(), rc=%s.", p11_get_ckr(loc_rc));
    }
    priv_wrap_key2 = CK_INVALID_HANDLE;

    if (s != NULL)
        free(s);

    return rc;
}

CK_RV do_tok2tok_tests(void)
{
    CK_ULONG i;
    CK_RV rc;

    for (i = 0; i < NUM_WRAPPING_TESTS; i++) {
        rc = do_wrapping_test(&wrapping_tests[i]);
        if (rc != CKR_OK)
          break;
    }

    return CKR_OK;
}

int main(int argc, char **argv)
{
    CK_C_INITIALIZE_ARGS cinit_args;
    int i, ret = 1;
    CK_BYTE user_pin[PKCS11_MAX_PIN_LEN];
    CK_ULONG user_pin_len;
    CK_RV rv;
    CK_FLAGS flags;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-slot1") == 0) {
            ++i;
            if (i >= argc) {
                printf("Slot number missing\n");
                return -1;
            }
            slot_id1 = atoi(argv[i]);
        } else if (strcmp(argv[i], "-slot2") == 0) {
            ++i;
            if (i >= argc) {
                printf("Slot number missing\n");
                return -1;
            }
            slot_id2 = atoi(argv[i]);
        } else if (strcmp(argv[i], "-rsa8k") == 0) {
            ++i;
            rsa8k = TRUE;
        } else if (strcmp(argv[i], "-h") == 0) {
            printf("usage:  %s [-slot1 <num>] [-slot2 <num>] [-rsa8k] [-h]\n\n",
                   argv[0]);
            printf("By default, Slot #1 and #2 are used\n\n");
            return -1;
        }
    }

    if (get_user_pin(user_pin))
        return CKR_FUNCTION_FAILED;
    user_pin_len = (CK_ULONG) strlen((char *) user_pin);

    printf("Using slots #%lu and #%lu...\n\n", slot_id1, slot_id2);

    rv = do_GetFunctionList();
    if (rv != TRUE) {
        testcase_fail("do_GetFunctionList() rc = %s", p11_get_ckr(rv));
        goto out;
    }

    testcase_setup();
    testcase_begin("Starting...");

    // Initialize
    memset(&cinit_args, 0x0, sizeof(cinit_args));
    cinit_args.flags = CKF_OS_LOCKING_OK;

    if ((rv = funcs->C_Initialize(&cinit_args))) {
        testcase_fail("C_Initialize() rc = %s", p11_get_ckr(rv));
        goto out;
    }

    // Open Session and login for slot 1
    testcase_new_assertion();
    flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
    rv = funcs->C_OpenSession(slot_id1, flags, NULL, NULL, &session1);
    if (rv != CKR_OK) {
        testcase_fail("C_OpenSession() on slot %lu rc = %s", slot_id1,
                      p11_get_ckr(rv));
        goto finalize;
    }
    testcase_pass("C_OpenSession on slot %lu", slot_id1);

    testcase_new_assertion();
    rv = funcs->C_Login(session1, CKU_USER, user_pin, user_pin_len);
    if (rv != CKR_OK) {
        testcase_fail("C_Login() on slot %lu rc = %s", slot_id1,
                      p11_get_ckr(rv));
        goto close_session;
    }
    testcase_pass("C_Login as User on slot %lu", slot_id1);

    // Open Session and login for slot 2
    testcase_new_assertion();
    flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
    rv = funcs->C_OpenSession(slot_id2, flags, NULL, NULL, &session2);
    if (rv != CKR_OK) {
        testcase_fail("C_OpenSession() on slot %lu rc = %s", slot_id2,
                      p11_get_ckr(rv));
        goto close_session;
    }
    testcase_pass("C_OpenSession on slot %lu", slot_id2);

    testcase_new_assertion();
    if (slot_id1 != slot_id2) {
        rv = funcs->C_Login(session2, CKU_USER, user_pin, user_pin_len);
        if (rv != CKR_OK) {
            testcase_fail("C_Login() on slot %lu rc = %s\n", slot_id2,
                           p11_get_ckr(rv));
            goto close_session;
        }
        testcase_pass("C_Login as User on slot %lu", slot_id2);
    } else {
        testcase_skip("C_Login as User on slot %lu (already logged in)",
                      slot_id2);
    }

    rv = do_tok2tok_tests();
    if (rv != CKR_OK)
        goto close_session;

    ret = 0;

close_session:
    if (session1 != CK_INVALID_HANDLE) {
        rv = funcs->C_CloseSession(session1);
        if (rv != CKR_OK) {
            testcase_fail("C_CloseSession() on slot %lu rc = %s", slot_id1,
                          p11_get_ckr(rv));
        }
    }
    if (session2 != CK_INVALID_HANDLE) {
        rv = funcs->C_CloseSession(session2);
        if (rv != CKR_OK) {
            testcase_fail("C_CloseSession() on slot %lu rc = %s", slot_id2,
                          p11_get_ckr(rv));
        }
    }
finalize:
    rv = funcs->C_Finalize(NULL);
    if (rv != CKR_OK) {
        testcase_fail("C_Finalize() rc = %s", p11_get_ckr(rv));
    }
out:
    testcase_print_result();
    return testcase_return(ret);
}
