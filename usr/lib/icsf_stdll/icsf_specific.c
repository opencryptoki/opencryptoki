/*
 * COPYRIGHT (c) International Business Machines Corp. 2001-2017
 *
 * This program is provided under the terms of the Common Public License,
 * version 1.0 (CPL-1.0). Any use, reproduction or distribution for this
 * software constitutes recipient's acceptance of CPL-1.0 terms which can be
 * found in the file LICENSE file or at
 * https://opensource.org/licenses/cpl1.0.php
 */

/*
 * openCryptoki ICSF token
 *
 * Author: Marcelo Cerri (mhcerri@br.ibm.com)
 *
 * Based on CCC token.
 *
 */

#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <pthread.h>
#include <errno.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include "pkcs11types.h"
#include "defs.h"
#include "host_defs.h"
#include "ec_defs.h"
#include "pbkdf.h"
#include "h_extern.h"
#include "tok_specific.h"
#include "tok_struct.h"
#include "icsf_config.h"
#include "icsf_specific.h"
#include "pbkdf.h"
#include "list.h"
#include "attributes.h"
#include "../api/apiproto.h"
#include "trace.h"
#include "shared_memory.h"
#include "slotmgr.h"
#include "../api/policy.h"
#include "cfgparser.h"
#include "configuration.h"

/* Default token attributes */
const char manuf[] = "IBM";
const char model[] = "ICSF";
const char descr[] = "IBM ICSF token";
const char label[] = "icsftok";

/* mechanisms provided by this token */
static const MECH_LIST_ELEMENT icsf_mech_list[] = {
    {CKM_DES_KEY_GEN, {8, 8, CKF_HW | CKF_GENERATE}},
    {CKM_DES_ECB, {8, 8, CKF_HW | CKF_ENCRYPT | CKF_DECRYPT}},
    {CKM_DES_CBC, {8, 8, CKF_HW | CKF_ENCRYPT | CKF_DECRYPT}},
    {CKM_DES_CBC_PAD,
     {8, 8, CKF_HW | CKF_ENCRYPT | CKF_DECRYPT | CKF_WRAP | CKF_UNWRAP}},
    {CKM_DES3_ECB, {24, 24, CKF_HW | CKF_ENCRYPT | CKF_DECRYPT}},
    {CKM_DES3_CBC, {24, 24, CKF_HW | CKF_ENCRYPT | CKF_DECRYPT}},
    {CKM_DES3_CBC_PAD,
     {24, 24, CKF_HW | CKF_ENCRYPT | CKF_DECRYPT | CKF_WRAP | CKF_UNWRAP}},
    {CKM_DES3_KEY_GEN, {24, 24, CKF_HW | CKF_GENERATE}},
    {CKM_DES2_KEY_GEN, {24, 24, CKF_HW | CKF_GENERATE}},
    {CKM_RSA_PKCS_KEY_PAIR_GEN, {512, 4096, CKF_HW | CKF_GENERATE_KEY_PAIR}},
    {CKM_RSA_PKCS,
     {512, 4096, CKF_HW | CKF_ENCRYPT | CKF_DECRYPT | CKF_WRAP | CKF_UNWRAP |
      CKF_SIGN | CKF_VERIFY }},
    {CKM_RSA_X_509,
     {512, 4096, CKF_HW | CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY }},
    {CKM_MD5_RSA_PKCS, {512, 4096, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA1_RSA_PKCS, {512, 4096, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA224_RSA_PKCS, {512, 4096, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA256_RSA_PKCS, {512, 4096, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA384_RSA_PKCS, {512, 4096, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA512_RSA_PKCS, {512, 4096, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA_1, {0, 0, CKF_DIGEST}},
    {CKM_SHA_1_HMAC, {80, 2048, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA224, {0, 0, CKF_DIGEST}},
    {CKM_SHA224_HMAC, {112, 2048, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA256, {0, 0, CKF_DIGEST}},
    {CKM_SHA256_HMAC, {128, 2048, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA384, {0, 0, CKF_DIGEST}},
    {CKM_SHA384_HMAC, {192, 2048, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA512, {0, 0, CKF_DIGEST}},
    {CKM_SHA512_HMAC, {256, 2048, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SHA3_224, {0, 0, CKF_DIGEST}},
  /*  {CKM_SHA3_224_HMAC, {0, 0, CKF_HW | CKF_SIGN | CKF_VERIFY}}, */
    {CKM_SHA3_256, {0, 0, CKF_DIGEST}},
  /*  {CKM_SHA3_256_HMAC, {0, 0, CKF_HW | CKF_SIGN | CKF_VERIFY}}, */
    {CKM_SHA3_384, {0, 0, CKF_DIGEST}},
  /*  {CKM_SHA3_384_HMAC, {0, 0, CKF_HW | CKF_SIGN | CKF_VERIFY}}, */
    {CKM_SHA3_512, {0, 0, CKF_DIGEST}},
  /*  {CKM_SHA3_512_HMAC, {0, 0, CKF_HW | CKF_SIGN | CKF_VERIFY}}, */
    {CKM_MD5, {0, 0, CKF_DIGEST}},
    {CKM_MD5_HMAC, {8, 2048, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_AES_KEY_GEN, {16, 32, CKF_HW | CKF_GENERATE}},
    {CKM_AES_ECB, {16, 32, CKF_HW | CKF_ENCRYPT | CKF_DECRYPT}},
    {CKM_AES_CBC, {16, 32, CKF_HW | CKF_ENCRYPT | CKF_DECRYPT}},
    {CKM_AES_CBC_PAD,
     {16, 32, CKF_HW | CKF_ENCRYPT | CKF_DECRYPT | CKF_WRAP | CKF_UNWRAP}},
    {CKM_DH_PKCS_KEY_PAIR_GEN, {512, 2048, CKF_HW | CKF_GENERATE_KEY_PAIR}},
    {CKM_DH_PKCS_DERIVE, {512, 2048, CKF_HW | CKF_DERIVE}},
    {CKM_DSA_KEY_PAIR_GEN, {512, 2048, CKF_HW | CKF_GENERATE_KEY_PAIR}},
    {CKM_DSA_SHA1, {512, 4096, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_DSA, {512, 2048, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_ECDSA_SHA1,
      {512, 4096, CKF_HW | CKF_SIGN | CKF_VERIFY | CKF_EC_F_P |
      CKF_EC_OID | CKF_EC_UNCOMPRESS}},
    {CKM_ECDSA_SHA224,
      {512, 4096, CKF_HW | CKF_SIGN | CKF_VERIFY | CKF_EC_F_P |
      CKF_EC_OID | CKF_EC_UNCOMPRESS}},
    {CKM_ECDSA_SHA256,
      {512, 4096, CKF_HW | CKF_SIGN | CKF_VERIFY | CKF_EC_F_P |
      CKF_EC_OID | CKF_EC_UNCOMPRESS}},
    {CKM_ECDSA_SHA384,
      {512, 4096, CKF_HW | CKF_SIGN | CKF_VERIFY | CKF_EC_F_P |
      CKF_EC_OID | CKF_EC_UNCOMPRESS}},
    {CKM_ECDSA_SHA512,
      {512, 4096, CKF_HW | CKF_SIGN | CKF_VERIFY | CKF_EC_F_P |
      CKF_EC_OID | CKF_EC_UNCOMPRESS}},
    {CKM_ECDSA,
     {160, 521, CKF_HW | CKF_SIGN | CKF_VERIFY | CKF_EC_F_P |
      CKF_EC_OID | CKF_EC_UNCOMPRESS}},
    {CKM_EC_KEY_PAIR_GEN,
     {160, 521, CKF_HW | CKF_GENERATE_KEY_PAIR | CKF_EC_F_P |
      CKF_EC_OID | CKF_EC_UNCOMPRESS}},
    {CKM_ECDH1_DERIVE,
       {160, 521, CKF_HW | CKF_DERIVE | CKF_EC_OID |
        CKF_EC_F_P | CKF_EC_UNCOMPRESS}},
    {CKM_SSL3_PRE_MASTER_KEY_GEN, {48, 48, CKF_HW | CKF_GENERATE}},
    {CKM_SSL3_MD5_MAC, {384, 384, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SSL3_SHA1_MAC, {384, 384, CKF_HW | CKF_SIGN | CKF_VERIFY}},
    {CKM_SSL3_MASTER_KEY_DERIVE, {48, 48, CKF_HW | CKF_DERIVE}},
    {CKM_SSL3_KEY_AND_MAC_DERIVE, {48, 48, CKF_HW | CKF_DERIVE}},
    {CKM_TLS_PRE_MASTER_KEY_GEN, {48, 48, CKF_HW | CKF_GENERATE}},
    {CKM_TLS_KEY_AND_MAC_DERIVE, {48, 48, CKF_HW | CKF_DERIVE}},
    {CKM_GENERIC_SECRET_KEY_GEN, {80, 2048, CKF_HW | CKF_GENERATE}},
};

static const CK_ULONG icsf_mech_list_len =
                (sizeof(icsf_mech_list) / sizeof(MECH_LIST_ELEMENT));

/* Each element of the list sessions should have this type: */
struct session_state {
    CK_SESSION_HANDLE session_id;
    LDAP *ld;

    /* List element */
    list_entry_t sessions;
};


/* Each element of the btree objects should have this type: */
struct icsf_object_mapping {
    struct bt_ref_hdr hdr;
    CK_SESSION_HANDLE session_id;
    struct icsf_object_record icsf_object;
    struct objstrength strength;
};

/*
 * Structure used to keep track of data used in multi-part operations.
 */
struct icsf_multi_part_context {
    int initiated;
    char chain_data[ICSF_CHAINING_DATA_LEN];
    char *data;
    size_t data_len;
    size_t used_data_len;
};

struct icsf_policy_attr {
    LDAP *ld;
    struct icsf_object_record *icsf_object;
    unsigned int attr_count;
    BerElement *get_attrs_result;
};

int icsf_to_ock_err(int icsf_return_code, int icsf_reason_code);

static CK_RV icsf_policy_get_attr(void *data,
                                  CK_ATTRIBUTE_TYPE type,
                                  CK_ATTRIBUTE **attr)
{
    CK_RV rc;
    int reason;
    struct icsf_policy_attr *d = data;
    CK_ATTRIBUTE *a;
    CK_ATTRIBUTE s = { .type = type, .ulValueLen = 0, .pValue = NULL };
    
    rc = icsf_get_attribute(d->ld, &reason, &d->get_attrs_result,
                            d->icsf_object, &s, 1);
    if (rc != CKR_OK) {
        TRACE_DEVEL("icsf_get_attribute failed\n");
        rc = icsf_to_ock_err(rc, reason);
        goto done;
    }

    if (s.ulValueLen == CK_UNAVAILABLE_INFORMATION) {
        TRACE_DEVEL("Size information for attribute 0x%lx not available\n",
                    type);
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    if (s.ulValueLen == 0) {
        TRACE_DEVEL("Zero size for attribute 0x%lx\n", type);
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    a = (CK_ATTRIBUTE *) malloc(sizeof(CK_ATTRIBUTE) + s.ulValueLen);
    if (!a) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }

    a->type = type;
    a->ulValueLen = s.ulValueLen;
    a->pValue = (CK_BYTE *) a + sizeof(CK_ATTRIBUTE);

    rc = icsf_get_attribute(d->ld, &reason, &d->get_attrs_result,
                            d->icsf_object, a, 1);
    if (rc != CKR_OK) {
        TRACE_DEVEL("icsf_get_attribute failed\n");
        free(a);
        rc = icsf_to_ock_err(rc, reason);
        goto done;
    }

    *attr = a;

    d->attr_count++;

done:
    if (d->attr_count == 0 && d->get_attrs_result != NULL) {
        ber_free(d->get_attrs_result, 1);
        d->get_attrs_result = NULL;
    }

    return rc;
}

static void icsf_policy_free_attr(void *data, CK_ATTRIBUTE *attr)
{
    struct icsf_policy_attr *d = data;

    free(attr);

    if (d->attr_count > 0) {
        d->attr_count--;

        if (d->attr_count == 0 && d->get_attrs_result != NULL) {
            ber_free(d->get_attrs_result, 1);
            d->get_attrs_result = NULL;
        }
    }
}

/*
 * Get the session specific structure.
 */
static struct session_state *get_session_state(STDLL_TokData_t * tokdata,
                                               CK_SESSION_HANDLE session_id)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    struct session_state *found = NULL;
    struct session_state *s;

    /* Lock sessions list */
    if (pthread_mutex_lock(&icsf_data->sess_list_mutex)) {
        TRACE_ERROR("Failed to lock mutex.\n");
        return NULL;
    }

    for_each_list_entry(&icsf_data->sessions, struct session_state, s, sessions) {
        if (s->session_id == session_id) {
            found = s;
            goto done;
        }
    }

done:
    /* Unlock */
    if (pthread_mutex_unlock(&icsf_data->sess_list_mutex)) {
        TRACE_ERROR("Mutex Unlock failed.\n");
        return NULL;
    }

    return found;
}

static void purge_object_mapping_cb(STDLL_TokData_t * tokdata, void *value,
                                    unsigned long node_num, void *p3)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;

    UNUSED(value);
    UNUSED(p3);

    /* Remove the object */
    bt_node_free(&icsf_data->objects, node_num, TRUE);
}

/*
 * Remove all mapped objects.
 */
static CK_RV purge_object_mapping(STDLL_TokData_t * tokdata)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;

    bt_for_each_node(tokdata, &icsf_data->objects, purge_object_mapping_cb,
                     NULL);

    return CKR_OK;
}

/* Store ICSF specific data for each slot*/
struct slot_data {
    int initialized;
    char conf_name[PATH_MAX + 1];
    char uri[PATH_MAX + 1];
    char dn[NAME_MAX + 1];
    char ca_file[PATH_MAX + 1];
    char cert_file[PATH_MAX + 1];
    char key_file[PATH_MAX + 1];
    int mech;
};

/*
 * Converts an ICSF reason code to an ock error code
 */
int icsf_to_ock_err(int icsf_return_code, int icsf_reason_code)
{
    switch (icsf_return_code) {
    case 0:
        return CKR_OK;
    case 4:
        switch (icsf_reason_code) {
        case 8000:
        case 11000:
            return CKR_SIGNATURE_INVALID;
        }
        break;
    case 8:
        switch (icsf_reason_code) {
        case 874:
            return CKR_CURVE_NOT_SUPPORTED;
        case 2116:
            return CKR_MECHANISM_PARAM_INVALID;
        case 2154:
            return CKR_KEY_TYPE_INCONSISTENT;
        case 2028:
            return CKR_WRAPPED_KEY_INVALID;
        case 3003:
            return CKR_BUFFER_TOO_SMALL;
        case 3009:
            return CKR_TEMPLATE_INCONSISTENT;
        case 3019:
            return CKR_SESSION_HANDLE_INVALID;
        case 3027:
            return CKR_SESSION_HANDLE_INVALID;
        case 3029:
            return CKR_ATTRIBUTE_TYPE_INVALID;
        case 3030:
            return CKR_ATTRIBUTE_VALUE_INVALID;
        case 3033:
            return CKR_TEMPLATE_INCOMPLETE;
        case 3034:
            return CKR_ACTION_PROHIBITED;
        case 3035:
            return CKR_ATTRIBUTE_READ_ONLY;
        case 3038:
            return CKR_KEY_FUNCTION_NOT_PERMITTED;
        case 3039:
            return CKR_KEY_TYPE_INCONSISTENT;
        case 3041:
            return CKR_KEY_NOT_WRAPPABLE;
        case 3043:
            return CKR_KEY_HANDLE_INVALID;
        case 3045:
            return CKR_KEY_UNEXTRACTABLE;
        case 72:
        case 11000:
            return CKR_DATA_LEN_RANGE;
        case 11028:
            return CKR_SIGNATURE_INVALID;
        }
        break;
    }
    return CKR_FUNCTION_FAILED;
}

/*
 * Called during C_Initialize.
 */
CK_RV icsftok_init(STDLL_TokData_t * tokdata, CK_SLOT_ID slot_id,
                   char *conf_name)
{
    CK_RV rc;
    icsf_private_data_t *icsf_data;

    TRACE_INFO("icsf %s slot=%lu running\n", __func__, slot_id);

    rc = ock_generic_filter_mechanism_list(tokdata,
                                           icsf_mech_list,
                                           icsf_mech_list_len,
                                           &(tokdata->mech_list),
                                           &(tokdata->mech_list_len));
    if (rc != CKR_OK) {
        TRACE_ERROR("Mechanism filtering failed!  rc = 0x%lx\n", rc);
        return rc;
    }

    icsf_data = calloc(1, sizeof(icsf_private_data_t));
    if (icsf_data == NULL)
        return CKR_HOST_MEMORY;
    list_init(&icsf_data->sessions);
    if (pthread_mutex_init(&icsf_data->sess_list_mutex, NULL) != 0) {
        TRACE_ERROR("Initializing session list lock failed.\n");
        free(icsf_data);
        return CKR_CANT_LOCK;
    }
    if (bt_init(&icsf_data->objects, free) != CKR_OK) {
        TRACE_ERROR("BTree init failed.\n");
        pthread_mutex_destroy(&icsf_data->sess_list_mutex);
        free(icsf_data);
        return CKR_FUNCTION_FAILED;
    }
    tokdata->private_data = icsf_data;

    icsf_data->slot_data = (struct slot_data *)
                           ((unsigned char *)tokdata->global_shm
                            + sizeof(*tokdata->global_shm));

    rc = XProcLock(tokdata);
    if (rc != CKR_OK)
        return CKR_FUNCTION_FAILED;

    strncpy(icsf_data->slot_data->conf_name, conf_name,
            sizeof(icsf_data->slot_data->conf_name) - 1);
    icsf_data->slot_data->conf_name[sizeof(icsf_data->slot_data->conf_name) - 1] = '\0';

    if (rc == CKR_OK)
        rc = XProcUnLock(tokdata);
    else
        XProcUnLock(tokdata);

    return rc;
}

static void config_parse_error(int line, int col, const char *msg)
{
    TRACE_ERROR("Error parsing config file: line %d column %d: %s\n", line, col,
                msg);
}

struct ref {
    char *key;
    char *addr;
    size_t len;
    int required;
};

static int check_keys(const char *conf_name, struct ref *refs, size_t refs_len)
{
    size_t i;

    for (i = 0; i < refs_len; i++) {
        if (refs[i].required && *refs[i].addr == '\0') {
            TRACE_ERROR("Missing required key \"%s\" in \"%s\".\n",
                        refs[i].key, conf_name);
            return -1;
        }
    }

    return 0;
}

static CK_RV config_parse_slot(const char *config_file,
                               struct ConfigIdxStructNode *slot,
                               struct ref *refs, size_t refs_len)
{
    struct ConfigBaseNode *c;
    int i;
    size_t k;
    char *str;

    TRACE_DEVEL("Slot: %lu\n", slot->idx);

    confignode_foreach(c, slot->value, i) {
        TRACE_DEVEL("Config node: '%s' type: %u line: %u\n",
                    c->key, c->type, c->line);

        str = confignode_getstr(c);
        if (str != NULL) {
            for (k = 0; k < refs_len; k++) {
                if (!strcasecmp(refs[k].key, c->key)) {
                    strncpy(refs[k].addr, str, refs[k].len);
                    refs[k].addr[refs[k].len - 1] = '\0';
                    goto found;
                }
            }

            TRACE_ERROR("Error parsing config file '%s': unexpected token '%s' "
                        "at line %u: \n", config_file, c->key, c->line);
            return CKR_FUNCTION_FAILED;

found:
            continue;
        }

        TRACE_ERROR("Error parsing config file '%s': unexpected token '%s' "
                    "at line %u: \n", config_file, c->key, c->line);
        return CKR_FUNCTION_FAILED;
    }

    return CKR_OK;
}

static CK_RV parse_config_file(const char *conf_name, CK_SLOT_ID slot_id,
                               struct icsf_config *data)
{
    FILE *file;
    struct ConfigBaseNode *c, *config = NULL;
    struct ConfigIdxStructNode *slot;
    CK_RV ret = CKR_OK;
    int i;
    struct icsf_config out_config;
    char out_str_mech[64];
    char fname[PATH_MAX];
    struct ref refs[] = {
        { "token_name",   out_config.name,      sizeof(out_config.name),      1 },
        { "token_manufacture", out_config.manuf, sizeof(out_config.manuf),    1 },
        { "token_model",  out_config.model,      sizeof(out_config.model),     1 },
        { "token_serial", out_config.serial,     sizeof(out_config.serial),    1 },
        { "mech",         out_str_mech,          sizeof(out_str_mech),         1 },
        { "uri",          out_config.uri,        sizeof(out_config.uri),       0 },
        { "binddn",       out_config.dn,         sizeof(out_config.dn),        0 },
        { "cacert",       out_config.ca_file,    sizeof(out_config.ca_file),   0 },
        { "cert",         out_config.cert_file,  sizeof(out_config.cert_file), 0 },
        { "key",          out_config.key_file,   sizeof(out_config.key_file),  0 },
    };
    const size_t refs_len = sizeof(refs) / sizeof(*refs);

    memset(&out_config, 0, sizeof(out_config));
    memset(out_str_mech, 0, sizeof(out_str_mech));

    /*
     * Resolve conf_name to an absolute path: absolute used as-is,
     * relative names are looked up under OCK_CONFDIR.
     */
    if (conf_name[0] == '/') {
        if (ock_snprintf(fname, sizeof(fname), "%s", conf_name) != 0) {
            TRACE_ERROR("conf_name too long: '%s'\n", conf_name);
            return CKR_FUNCTION_FAILED;
        }
    } else {
        if (ock_snprintf(fname, sizeof(fname), "%s/%s",
                         OCK_CONFDIR, conf_name) != 0) {
            TRACE_ERROR("conf_path too long: '%s/%s'\n", OCK_CONFDIR, conf_name);
            return CKR_FUNCTION_FAILED;
        }
    }

    file = fopen(fname, "r");
    if (file == NULL) {
        TRACE_ERROR("Error opening config file '%s': %s\n", fname,
                    strerror(errno));
        return CKR_FUNCTION_FAILED;
    }

    ret = parse_configlib_file(file, &config, config_parse_error, 0);
    fclose(file);
    if (ret != 0) {
        TRACE_ERROR("Error parsing config file '%s'\n", fname);
        ret = CKR_FUNCTION_FAILED;
        goto done;
    }

    confignode_foreach(c, config, i) {
        TRACE_DEVEL("Config node: '%s' type: %u line: %u\n",
                    c->key, c->type, c->line);

        if (confignode_hastype(c, CT_IDX_STRUCT)) {
            slot = confignode_to_idxstruct(c);
            if (strcmp(slot->base.key, "slot") == 0 &&
                slot->idx == slot_id) {
                ret = config_parse_slot(conf_name, slot, refs, refs_len);
                if (ret != 0)
                    break;
                continue;
            }

            TRACE_ERROR("Error parsing config file '%s': unexpected token '%s' "
                        "at line %u: \n", fname, c->key, c->line);
            ret = -1;
            break;
        }

        TRACE_ERROR("Error parsing config file '%s': unexpected token '%s' "
                    "at line %u: \n", fname, c->key, c->line);
        ret = CKR_FUNCTION_FAILED;
        break;
    }

    if (ret != CKR_OK)
        goto done;

    if (check_keys(fname, refs, refs_len)) {
        ret = CKR_FUNCTION_FAILED;
        goto done;
    }

    /* Parse mechanism type */
    if (!strcmp(out_str_mech, "SIMPLE")) {
        out_config.mech = ICSF_CFG_MECH_SIMPLE;
    } else if (!strcmp(out_str_mech, "SASL")) {
        out_config.mech = ICSF_CFG_MECH_SASL;
    } else {
        TRACE_ERROR("Unknown mechanism type found: %s\n", out_str_mech);
        ret = CKR_FUNCTION_FAILED;
        goto done;
    }

    /* Copy output data. */
    memcpy(data, &out_config, sizeof(*data));

    #if DEBUG
    {
        size_t i;
        TRACE_DEVEL("ICSF configs for slot %lu.\n", slot_id);
        for (i = 0; i < refs_len; i++) {
            TRACE_DEVEL(" %s = \"%s\"\n", refs[i].key,
                        refs[i].addr);
        }
    }
    #endif

done:
    confignode_deepfree(config);
    return ret;
}

CK_RV token_specific_init_token_data(STDLL_TokData_t * tokdata,
                                     CK_SLOT_ID slot_id)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    const char *conf_name = NULL;
    struct icsf_config config;

    rc = XProcLock(tokdata);
    if (rc != CKR_OK)
        return CKR_FUNCTION_FAILED;

    if (icsf_data->slot_data == NULL) {
        TRACE_ERROR("ICSF slot data not initialized.\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /* Check if data needs to be retrieved for this slot */
    if (icsf_data->slot_data->initialized) {
        TRACE_DEVEL("Slot data already initialized for slot %lu. "
                    "Skipping it\n", slot_id);
        goto done;
    }

    /* Check config file */
    conf_name = icsf_data->slot_data->conf_name;
    if (!conf_name || !conf_name[0]) {
        TRACE_ERROR("Missing config for slot %lu.\n", slot_id);
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    TRACE_DEVEL("conf_name=\"%s\".\n", conf_name);
    if (parse_config_file(conf_name, slot_id, &config)) {
        TRACE_ERROR("Failed to parse config for slot %lu.\n", slot_id);
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /* Copy general info */
    memcpy(tokdata->nv_token_data->token_info.label, config.name,
           MIN(strlen(config.name),
               sizeof(tokdata->nv_token_data->token_info.label)));
    memcpy(tokdata->nv_token_data->token_info.manufacturerID, config.manuf,
           MIN(strlen(config.manuf),
               sizeof(tokdata->nv_token_data->token_info.manufacturerID)));
    memcpy(tokdata->nv_token_data->token_info.model, config.model,
           MIN(strlen(config.model),
               sizeof(tokdata->nv_token_data->token_info.model)));
    memcpy(tokdata->nv_token_data->token_info.serialNumber, config.serial,
           MIN(strlen(config.serial),
               sizeof(tokdata->nv_token_data->token_info.serialNumber)));

    /* Copy ICSF specific info */
    memcpy(icsf_data->slot_data->uri, config.uri,
           MIN(sizeof(config.uri), sizeof(icsf_data->slot_data->uri)));
    memcpy(icsf_data->slot_data->dn, config.dn,
           MIN(sizeof(config.dn), sizeof(icsf_data->slot_data->dn)));
    memcpy(icsf_data->slot_data->ca_file, config.ca_file,
           MIN(sizeof(config.ca_file), sizeof(icsf_data->slot_data->ca_file)));
    memcpy(icsf_data->slot_data->cert_file, config.cert_file,
           MIN(sizeof(config.cert_file), sizeof(icsf_data->slot_data->cert_file)));
    memcpy(icsf_data->slot_data->key_file, config.key_file,
           MIN(sizeof(config.key_file), sizeof(icsf_data->slot_data->key_file)));
    icsf_data->slot_data->initialized = 1;
    icsf_data->slot_data->mech = config.mech;

    /*
     * The ICSF token is provisioned by pkcsicsf -a without going through
     * C_InitToken, so CKF_TOKEN_INITIALIZED is never set by the normal
     * SC_InitToken path.  Set it here instead: this function is called
     * exactly once, when NVTOK.DAT does not yet exist, which is the
     * functional equivalent of "token has been initialised".
     */
    tokdata->nv_token_data->token_info.flags |= CKF_TOKEN_INITIALIZED;

done:
    if (rc == CKR_OK)
        rc = XProcUnLock(tokdata);
    else
        XProcUnLock(tokdata);

    return rc;
}

CK_RV token_specific_load_token_data(STDLL_TokData_t * tokdata,
                                     CK_SLOT_ID slot_id, FILE * fh)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc;
    struct slot_data data;

    if (fread(&data, sizeof(data), 1, fh) != 1) {
        /*
         * Short NVTOK.DAT: the common load_token_data() layer has already
         * read and parsed the TOKEN_DATA portion (PIN hashes, flags, label).
         * What is missing here is only the ICSF-specific struct slot_data
         * appendage that follows TOKEN_DATA in a fully-written NVTOK.DAT.
         * pkcsicsf -a intentionally omits this appendage so the stdll can
         * fill it in on first use.
         *
         * Parse the per-token config file now to populate the connection
         * details (URI, DN, cert paths, mech), then persist the full NVTOK.DAT
         * so this path is not taken again.
         */
        if (feof(fh)) {
            TRACE_DEVEL("NVTOK.DAT has no slot_data appendage yet, "
                        "initializing from config file.\n");
            rc = token_specific_init_token_data(tokdata, slot_id);
            if (rc != CKR_OK)
                return rc;
            return save_token_data(tokdata, slot_id);
        }
        TRACE_ERROR("Failed to read ICSF slot data.\n");
        return CKR_FUNCTION_FAILED;
    }

    rc = XProcLock(tokdata);
    if (rc != CKR_OK)
        return CKR_FUNCTION_FAILED;

    if (icsf_data->slot_data == NULL) {
        TRACE_ERROR("ICSF slot data not initialized.\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    memcpy(icsf_data->slot_data, &data, sizeof(data));

done:
    if (rc == CKR_OK)
        rc = XProcUnLock(tokdata);
    else
        XProcUnLock(tokdata);

    return rc;
}

CK_RV token_specific_save_token_data(STDLL_TokData_t * tokdata,
                                     CK_SLOT_ID slot_id, FILE * fh)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc;

    UNUSED(slot_id);

    rc = XProcLock(tokdata);
    if (rc != CKR_OK)
        return CKR_FUNCTION_FAILED;

    if (icsf_data->slot_data == NULL) {
        TRACE_ERROR("ICSF slot data not initialized.\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    if (!fwrite(icsf_data->slot_data, sizeof(*icsf_data->slot_data), 1, fh)) {
        TRACE_ERROR("Failed to write ICSF slot data.\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

done:
    if (rc == CKR_OK)
        rc = XProcUnLock(tokdata);
    else
        XProcUnLock(tokdata);

    return rc;
}

/*
 * Initialize the shared memory region. ICSF has to use a custom method for
 * this because it uses additional data in the shared memory and in the future
 * multiple slots should be supported for ICSF.
 */
CK_RV token_specific_attach_shm(STDLL_TokData_t * tokdata, CK_SLOT_ID slot_id)
{
    CK_RV rc;
    int ret;
    void *ptr;
    LW_SHM_TYPE **shm = &tokdata->global_shm;
    size_t len = sizeof(**shm) + sizeof(struct slot_data);
    char shm_id[PATH_MAX];

    UNUSED(slot_id);

    if (get_pk_dir(tokdata, shm_id, PATH_MAX) == NULL) {
        TRACE_ERROR("pk_dir buffer overflow");
        return CKR_FUNCTION_FAILED;
    }

    TRACE_DEVEL("Attaching to shared memory \"%s\".\n", shm_id);

    rc = XProcLock(tokdata);
    if (rc != CKR_OK)
        return CKR_FUNCTION_FAILED;

    /*
     * Attach to an existing shared memory region or create it if it doesn't
     * exists. When the it's created (ret=0) the region is initialized with
     * zeroes.
     */
    ret = sm_open(shm_id, 0660, (void **) &ptr, len, 1, tokdata->tokgroup);
    if (ret < 0) {
        TRACE_ERROR("Failed to open shared memory \"%s\".\n", shm_id);
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    *shm = ptr;

done:
    if (rc == CKR_OK)
        rc = XProcUnLock(tokdata);
    else
        XProcUnLock(tokdata);

    return rc;
}

CK_RV reset_token_data(STDLL_TokData_t * tokdata, CK_SLOT_ID slot_id,
                       CK_CHAR_PTR pin, CK_ULONG pin_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    TOKEN_DATA_VERSION *dat = &tokdata->nv_token_data->dat;
    CK_BYTE mk[MAX_KEY_SIZE] = { 0 };
    CK_BYTE racf_pass[PIN_SIZE] = { 0 };
    int mk_len = sizeof(mk);
    int racf_pass_len = sizeof(racf_pass);
    char pk_dir_buf[PATH_MAX];
    char fname[PATH_MAX];
    const char *tokname;
    CK_RV rc = CKR_OK, rc2;

    /* Remove user's masterkey */
    if (icsf_data->slot_data->mech == ICSF_CFG_MECH_SIMPLE) {
        if (get_pk_dir(tokdata, pk_dir_buf, PATH_MAX) == NULL) {
            TRACE_ERROR("pk_dir_buf overflow\n");
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }
        if (ock_snprintf(fname, PATH_MAX, "%s/MK_USER", pk_dir_buf) != 0) {
            TRACE_ERROR("MK_USER filename buffer overflow\n");
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }
        if (unlink(fname) && errno == ENOENT)
            TRACE_WARNING("Failed to remove \"%s\".\n", fname);

        /* Load master key from MK_SO */
        if (ock_snprintf(fname, PATH_MAX, "%s/MK_SO", pk_dir_buf) != 0) {
            TRACE_ERROR("MK_SO filename buffer overflow\n");
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }
        if (tokdata->version >= TOK_NEW_DATA_STORE) {
            /* New format: derive SO wrap key from current dat params + pin */
            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pin, pin_len,
                                           dat->so_wrap_salt, 64,
                                           dat->so_wrap_it, EVP_sha512(),
                                           256 / 8, tokdata->so_wrap_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 for SO wrap key failed.\n");
                goto done;
            }
            rc = get_masterkey_v3(tokdata, tokdata->so_wrap_key, fname,
                                  tokdata->master_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("Failed to load masterkey v3 \"%s\".\n", fname);
                goto done;
            }
            mk_len = AES_KEY_SIZE_256;
            memcpy(mk, tokdata->master_key, mk_len);
        } else {
            if (get_masterkey(tokdata, pin, pin_len, fname, mk, &mk_len)) {
                TRACE_DEVEL("Failed to load masterkey \"%s\".\n", fname);
                rc = CKR_FUNCTION_FAILED;
                goto done;
            }
        }

        /* Hold XProcLock across the RACF read-modify-write so that a
         * concurrent 'pkcsicsf -p' cannot overwrite the RACF file while we
         * are reading it, and vice versa. */
        rc = XProcLock(tokdata);
        if (rc != CKR_OK) {
            TRACE_ERROR("Process Lock Failed.\n");
            goto done;
        }

        /* Load RACF password */
        if (tokdata->version >= TOK_NEW_DATA_STORE) {
            rc = get_racf_v3(tokdata, mk, racf_pass, &racf_pass_len);
        } else {
            rc = get_racf(tokdata, mk, mk_len, racf_pass, &racf_pass_len);
        }
        if (rc != CKR_OK) {
            rc = XProcUnLock(tokdata);
            if (rc != CKR_OK)
                TRACE_ERROR("Failed to release process lock.\n");
            TRACE_DEVEL("Failed to get RACF password.\n");
            goto done;
        }

        /* Generate new master key */
        if (get_randombytes(mk, AES_KEY_SIZE_256)) {
            rc = XProcUnLock(tokdata);
            if (rc != CKR_OK)
                TRACE_ERROR("Failed to release process lock.\n");
            TRACE_DEVEL("Failed to generate new master key.\n");
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }
        mk_len = AES_KEY_SIZE_256;

        if ((tokdata->statistics->flags & STATISTICS_FLAG_COUNT_INTERNAL) != 0)
            tokdata->statistics->increment_func(tokdata->statistics,
                                                tokdata->slot_id,
                                                &tokdata->store_strength.mk_keygen,
                                                tokdata->store_strength.mk_strength);

        /* Save RACF password under the new master key */
        tokname = strrchr(tokdata->data_store, '/');
        tokname = tokname ? tokname + 1 : tokdata->data_store;
        if (tokdata->version >= TOK_NEW_DATA_STORE) {
            rc = secure_racf_v3(tokdata, racf_pass,
                                (CK_ULONG)racf_pass_len, mk, tokname);
        } else {
            rc = secure_racf(tokdata, racf_pass, (CK_ULONG)racf_pass_len,
                             mk, (CK_ULONG)mk_len, tokname);
        }
        rc2 = XProcUnLock(tokdata);
        if (rc2 != CKR_OK) {
            TRACE_ERROR("Failed to release process lock.\n");
            if (rc == CKR_OK)
                rc = rc2;
            goto done;
        }
        if (rc != CKR_OK) {
            TRACE_DEVEL("Failed to save racf password.\n");
            goto done;
        }
    }

    /* Reset token data and keep token name */
    icsf_data->slot_data->initialized = 0;
    load_token_data(tokdata, slot_id);
    init_slotInfo(&tokdata->slot_info);
    tokdata->nv_token_data->token_info.flags |= CKF_TOKEN_INITIALIZED;
    tokdata->nv_token_data->token_info.flags &= ~(CKF_USER_PIN_INITIALIZED |
            CKF_USER_PIN_LOCKED | CKF_USER_PIN_FINAL_TRY |
            CKF_USER_PIN_COUNT_LOW);

    if (icsf_data->slot_data->mech == ICSF_CFG_MECH_SIMPLE) {
        if (tokdata->version >= TOK_NEW_DATA_STORE) {
            /*
             * New format: re-derive SO login and wrap keys for the actual
             * SO pin and store them in the reloaded TOKEN_DATA_VERSION.
             * dat now points to the freshly loaded nv_token_data after
             * load_token_data above.
             */
            dat = &tokdata->nv_token_data->dat;

            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pin, pin_len,
                                           dat->so_login_salt, 64,
                                           dat->so_login_it, EVP_sha512(),
                                           256 / 8, dat->so_login_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 for SO login key failed.\n");
                goto done;
            }

            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pin, pin_len,
                                           dat->so_wrap_salt, 64,
                                           dat->so_wrap_it, EVP_sha512(),
                                           256 / 8, tokdata->so_wrap_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 for SO wrap key failed.\n");
                goto done;
            }

            memcpy(tokdata->master_key, mk, AES_KEY_SIZE_256);
            if (ock_snprintf(fname, PATH_MAX, "%s/MK_SO", pk_dir_buf) != 0) {
                TRACE_ERROR("MK_SO filename buffer overflow\n");
                rc = CKR_FUNCTION_FAILED;
                goto done;
            }
            rc = secure_masterkey_v3(tokdata, mk, tokdata->so_wrap_key, fname);
        } else {
            rc = secure_masterkey(tokdata, mk, mk_len, pin, pin_len, fname);
        }
        if (rc != CKR_OK) {
            TRACE_DEVEL("Failed to save the new master key.\n");
            goto done;
        }
    }

    if (save_token_data(tokdata, slot_id)) {
        TRACE_DEVEL("Failed to save token data.\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

done:
    OPENSSL_cleanse(mk, sizeof(mk));
    OPENSSL_cleanse(racf_pass, sizeof(racf_pass));
    return rc;
}

/*
 * Initialize token.
 *
 * C_InitToken resets the local credential store (NVTOK.DAT, MK_SO, MK_USER)
 * without touching any objects stored on the remote z/OS ICSF server.
 * Destroying remote ICSF objects is intentionally omitted: the ICSF token is
 * managed externally and C_InitToken is not a meaningful "wipe" operation for
 * it.  The local in-memory object cache is purged so that stale handles are
 * not used after the credential reset.
 */
CK_RV icsftok_init_token(STDLL_TokData_t * tokdata, CK_SLOT_ID slot_id,
                         CK_CHAR_PTR pin, CK_ULONG pin_len, CK_CHAR_PTR label)
{
    TOKEN_DATA_VERSION *dat = &tokdata->nv_token_data->dat;
    CK_BYTE hash_sha[SHA1_HASH_SIZE];
    CK_BYTE login_key[32];
    CK_RV rc = CKR_OK;

    UNUSED(label);

    /* Check SO PIN */
    if (tokdata->version >= TOK_NEW_DATA_STORE) {
        rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pin, pin_len,
                                       dat->so_login_salt, 64,
                                       dat->so_login_it, EVP_sha512(),
                                       256 / 8, login_key);
        if (rc != CKR_OK) {
            TRACE_DEVEL("PBKDF2 failed.\n");
            goto done;
        }
        if (CRYPTO_memcmp(dat->so_login_key, login_key, 32) != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_PIN_INCORRECT));
            rc = CKR_PIN_INCORRECT;
            goto done;
        }
    } else {
        rc = compute_sha1(tokdata, pin, pin_len, hash_sha);
        if (rc != CKR_OK)
            goto done;
        if (CRYPTO_memcmp(tokdata->nv_token_data->so_pin_sha, hash_sha,
                          SHA1_HASH_SIZE) != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_PIN_INCORRECT));
            rc = CKR_PIN_INCORRECT;
            goto done;
        }
    }

    if ((rc = reset_token_data(tokdata, slot_id, pin, pin_len)))
        goto done;

    /* Purge the in-memory object handle cache only; remote objects are kept */
    if (purge_object_mapping(tokdata)) {
        TRACE_DEVEL("Failed to purge objects.\n");
        rc = CKR_FUNCTION_FAILED;
    }

done:
    OPENSSL_cleanse(hash_sha, sizeof(hash_sha));
    OPENSSL_cleanse(login_key, sizeof(login_key));
    return rc;
}

CK_RV icsftok_init_pin(STDLL_TokData_t * tokdata, SESSION * sess,
                       CK_CHAR_PTR pPin, CK_ULONG ulPinLen)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    TOKEN_DATA_VERSION *dat = &tokdata->nv_token_data->dat;
    TOKEN_DATA_VERSION dat_snap;
    CK_RV rc = CKR_OK;
    CK_BYTE hash_sha[SHA1_HASH_SIZE];
    CK_BYTE user_login_key[32];
    char fname[PATH_MAX];
    char pk_dir_buf[PATH_MAX];

    UNUSED(sess);

    memset(user_login_key, 0, sizeof(user_login_key));

    /*
     * Snapshot the salt/iteration parameters from shared memory under
     * XProcLock before any PBKDF2 derivation.  A concurrent SC_SetPIN from
     * another process must not be able to overwrite them mid-derivation.
     */
    if (tokdata->version >= TOK_NEW_DATA_STORE) {
        rc = XProcLock(tokdata);
        if (rc != CKR_OK) {
            TRACE_ERROR("Failed to get process lock.\n");
            return rc;
        }
        dat_snap = tokdata->nv_token_data->dat;
        rc = XProcUnLock(tokdata);
        if (rc != CKR_OK) {
            TRACE_ERROR("Failed to release process lock.\n");
            OPENSSL_cleanse(&dat_snap, sizeof(dat_snap));
            return rc;
        }
    }

    /* Protect the master key in MK_USER and (for new format) derive the
     * user login key into a local buffer; it will be copied into shared
     * memory inside XProcLock below.
     */
    if (icsf_data->slot_data->mech == ICSF_CFG_MECH_SIMPLE) {
        if (get_pk_dir(tokdata, pk_dir_buf, PATH_MAX) == NULL) {
            TRACE_ERROR("pk_dir_buf overflow\n");
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }
        if (ock_snprintf(fname, PATH_MAX, "%s/MK_USER", pk_dir_buf) != 0) {
            TRACE_ERROR("MK_USER filename buffer overflow\n");
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }

        if (tokdata->version >= TOK_NEW_DATA_STORE) {
            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pPin, ulPinLen,
                                           dat_snap.user_login_salt, 64,
                                           dat_snap.user_login_it,
                                           EVP_sha512(), 256 / 8,
                                           user_login_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 for user login key failed.\n");
                goto done;
            }
            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pPin, ulPinLen,
                                           dat_snap.user_wrap_salt, 64,
                                           dat_snap.user_wrap_it,
                                           EVP_sha512(), 256 / 8,
                                           tokdata->user_wrap_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 for user wrap key failed.\n");
                goto done;
            }
            rc = secure_masterkey_v3(tokdata, tokdata->master_key,
                                     tokdata->user_wrap_key, fname);
        } else {
            rc = secure_masterkey(tokdata, tokdata->master_key,
                                  AES_KEY_SIZE_256, pPin, ulPinLen, fname);
        }
        if (rc != CKR_OK) {
            TRACE_DEVEL("Could not create MK_USER.\n");
            goto done;
        }
    } else if (tokdata->version >= TOK_NEW_DATA_STORE) {
        /* SASL mode: derive user login key into local buffer */
        rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pPin, ulPinLen,
                                       dat_snap.user_login_salt, 64,
                                       dat_snap.user_login_it,
                                       EVP_sha512(), 256 / 8, user_login_key);
        if (rc != CKR_OK) {
            TRACE_DEVEL("PBKDF2 for user login key failed.\n");
            goto done;
        }
    }

    rc = XProcLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get process lock.\n");
        goto done;
    }

    if (tokdata->version >= TOK_NEW_DATA_STORE) {
        /* New format: commit the derived login key into shared memory */
        memcpy(dat->user_login_key, user_login_key, 32);
    } else {
        /* Legacy: compute SHA1 and store in user_pin_sha */
        rc = compute_sha1(tokdata, pPin, ulPinLen, hash_sha);
        if (rc != CKR_OK) {
            TRACE_ERROR("Hash Computation Failed.\n");
            rc = XProcUnLock(tokdata);
            if (rc != CKR_OK)
                TRACE_ERROR("Failed to release process lock.\n");
            OPENSSL_cleanse(hash_sha, sizeof(hash_sha));
            goto done;
        }
        memcpy(tokdata->nv_token_data->user_pin_sha, hash_sha, SHA1_HASH_SIZE);
        OPENSSL_cleanse(hash_sha, sizeof(hash_sha));
    }
    tokdata->nv_token_data->token_info.flags |= CKF_USER_PIN_INITIALIZED;
    tokdata->nv_token_data->token_info.flags &= ~(CKF_USER_PIN_TO_BE_CHANGED);
    tokdata->nv_token_data->token_info.flags &= ~(CKF_USER_PIN_LOCKED);

    rc = XProcUnLock(tokdata);
    if (rc != CKR_OK)
        TRACE_ERROR("Process Lock Failed.\n");

done:
    OPENSSL_cleanse(&dat_snap, sizeof(dat_snap));
    OPENSSL_cleanse(user_login_key, sizeof(user_login_key));
    return rc;
}

CK_RV icsftok_set_pin(STDLL_TokData_t * tokdata, SESSION * sess,
                      CK_CHAR_PTR pOldPin, CK_ULONG ulOldLen,
                      CK_CHAR_PTR pNewPin, CK_ULONG ulNewLen)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    TOKEN_DATA_VERSION *dat = &tokdata->nv_token_data->dat;
    TOKEN_DATA_VERSION dat_snap;
    CK_RV rc = CKR_OK;
    CK_BYTE user_pin_sha_snap[SHA1_HASH_SIZE];
    CK_BYTE so_pin_sha_snap[SHA1_HASH_SIZE];
    CK_BYTE new_hash_sha[SHA1_HASH_SIZE];
    CK_BYTE old_hash_sha[SHA1_HASH_SIZE];
    CK_BYTE old_login_key[32];
    CK_BYTE new_login_key[32];
    CK_BYTE new_wrap_key[32] = { 0 };
    CK_BYTE new_login_salt[64];
    CK_BYTE new_wrap_salt[64];
    uint64_t new_login_it, new_wrap_it;
    char pk_dir_buf[PATH_MAX];
    char fname[PATH_MAX];

    /* check the length requirements */
    if ((ulNewLen < MIN_PIN_LEN) || (ulNewLen > MAX_PIN_LEN)) {
        TRACE_ERROR("%s\n", ock_err(ERR_PIN_LEN_RANGE));
        return CKR_PIN_LEN_RANGE;
    }

    /*
     * Snapshot PIN material from shared memory under XProcLock before any
     * PBKDF2 derivation.  A concurrent SC_Login or SC_SetPIN from another
     * process must not overwrite those fields mid-derivation.
     */
    rc = XProcLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get process lock.\n");
        return rc;
    }
    dat_snap = tokdata->nv_token_data->dat;
    memcpy(user_pin_sha_snap, tokdata->nv_token_data->user_pin_sha,
           SHA1_HASH_SIZE);
    memcpy(so_pin_sha_snap, tokdata->nv_token_data->so_pin_sha,
           SHA1_HASH_SIZE);
    rc = XProcUnLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to release process lock.\n");
        goto done;
    }

    if ((sess->session_info.state == CKS_RW_USER_FUNCTIONS) ||
        (sess->session_info.state == CKS_RW_PUBLIC_SESSION)) {

        /* Verify old user PIN */
        if (tokdata->version >= TOK_NEW_DATA_STORE) {
            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pOldPin, ulOldLen,
                                           dat_snap.user_login_salt, 64,
                                           dat_snap.user_login_it,
                                           EVP_sha512(), 256 / 8,
                                           old_login_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 failed.\n");
                goto done;
            }
            if (CRYPTO_memcmp(dat_snap.user_login_key, old_login_key,
                              32) != 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INCORRECT));
                rc = CKR_PIN_INCORRECT;
                goto done;
            }
            /* Generate fresh salts for the new PIN */
            new_login_it = USER_KDF_LOGIN_IT;
            memcpy(new_login_salt, USER_KDF_LOGIN_PURPOSE, 32);
            rc = rng_generate(tokdata, new_login_salt + 32, 32);
            if (rc != CKR_OK) {
                TRACE_DEVEL("rng_generate failed.\n");
                goto done;
            }

            new_wrap_it = USER_KDF_WRAP_IT;
            memcpy(new_wrap_salt, USER_KDF_WRAP_PURPOSE, 32);
            rc = rng_generate(tokdata, new_wrap_salt + 32, 32);
            if (rc != CKR_OK) {
                TRACE_DEVEL("rng_generate failed.\n");
                goto done;
            }

            /* Derive new login key with the fresh salt and check it
             * differs from the old one (compare under the old salt so
             * a same-PIN rejection works even when the salt changes) */
            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pNewPin, ulNewLen,
                                           dat_snap.user_login_salt, 64,
                                           dat_snap.user_login_it,
                                           EVP_sha512(), 256 / 8,
                                           new_login_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 failed.\n");
                goto done;
            }
            if (CRYPTO_memcmp(old_login_key, new_login_key, 32) == 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INVALID));
                rc = CKR_PIN_INVALID;
                goto done;
            }

            /* Re-derive new login key under the fresh salt for storage */
            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pNewPin, ulNewLen,
                                           new_login_salt, 64,
                                           new_login_it, EVP_sha512(),
                                           256 / 8, new_login_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 failed.\n");
                goto done;
            }
        } else {
            rc = compute_sha1(tokdata, pNewPin, ulNewLen, new_hash_sha);
            rc |= compute_sha1(tokdata, pOldPin, ulOldLen, old_hash_sha);
            if (rc != CKR_OK) {
                TRACE_ERROR("Hash Computation Failed.\n");
                goto done;
            }
            if (CRYPTO_memcmp(old_hash_sha, new_hash_sha,
                              SHA1_HASH_SIZE) == 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INVALID));
                rc = CKR_PIN_INVALID;
                goto done;
            }
            if (CRYPTO_memcmp(user_pin_sha_snap, old_hash_sha,
                              SHA1_HASH_SIZE) != 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INCORRECT));
                rc = CKR_PIN_INCORRECT;
                goto done;
            }
            /* check that new pin is not the default */
            if (CRYPTO_memcmp(new_hash_sha, default_user_pin_sha,
                              SHA1_HASH_SIZE) == 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INVALID));
                rc = CKR_PIN_INVALID;
                goto done;
            }
        }

        /* Re-wrap master key with new user pin */
        if (icsf_data->slot_data->mech == ICSF_CFG_MECH_SIMPLE) {
            if (get_pk_dir(tokdata, pk_dir_buf, PATH_MAX) == NULL) {
                TRACE_ERROR("pk_dir buffer overflow\n");
                rc = CKR_FUNCTION_FAILED;
                goto done;
            }
            if (ock_snprintf(fname, PATH_MAX, "%s/MK_USER", pk_dir_buf) != 0) {
                TRACE_ERROR("MK_USER buffer overflow\n");
                rc = CKR_FUNCTION_FAILED;
                goto done;
            }
            if (tokdata->version >= TOK_NEW_DATA_STORE) {
                rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pNewPin, ulNewLen,
                                               new_wrap_salt, 64,
                                               new_wrap_it, EVP_sha512(),
                                               256 / 8, new_wrap_key);
                if (rc != CKR_OK) {
                    TRACE_DEVEL("PBKDF2 for user wrap key failed.\n");
                    goto done;
                }
                rc = secure_masterkey_v3(tokdata, tokdata->master_key,
                                         new_wrap_key, fname);
            } else {
                rc = secure_masterkey(tokdata, tokdata->master_key,
                                      AES_KEY_SIZE_256, pNewPin, ulNewLen,
                                      fname);
            }
            if (rc != CKR_OK) {
                TRACE_ERROR("Save Master Key Failed.\n");
                goto done;
            }
        }

        /* grab lock and update shared memory */
        rc = XProcLock(tokdata);
        if (rc != CKR_OK) {
            TRACE_ERROR("Process Lock Failed.\n");
            goto done;
        }

        if (tokdata->version >= TOK_NEW_DATA_STORE) {
            memcpy(dat->user_login_key, new_login_key, 32);
            memcpy(dat->user_login_salt, new_login_salt, 64);
            dat->user_login_it = new_login_it;
            memcpy(tokdata->user_wrap_key, new_wrap_key, 32);
            memcpy(dat->user_wrap_salt, new_wrap_salt, 64);
            dat->user_wrap_it = new_wrap_it;
        } else {
            memcpy(tokdata->nv_token_data->user_pin_sha, new_hash_sha,
                   SHA1_HASH_SIZE);
        }
        tokdata->nv_token_data->token_info.flags &=
            ~(CKF_USER_PIN_TO_BE_CHANGED);

        rc = XProcUnLock(tokdata);
        if (rc != CKR_OK) {
            TRACE_ERROR("Process Lock Failed.\n");
            goto done;
        }

    } else if (sess->session_info.state == CKS_RW_SO_FUNCTIONS) {

        /* Verify old SO PIN */
        if (tokdata->version >= TOK_NEW_DATA_STORE) {
            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pOldPin, ulOldLen,
                                           dat_snap.so_login_salt, 64,
                                           dat_snap.so_login_it,
                                           EVP_sha512(), 256 / 8,
                                           old_login_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 failed.\n");
                goto done;
            }
            if (CRYPTO_memcmp(dat_snap.so_login_key, old_login_key, 32) != 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INCORRECT));
                rc = CKR_PIN_INCORRECT;
                goto done;
            }
            /* Generate fresh salts for the new SO PIN */
            new_login_it = SO_KDF_LOGIN_IT;
            memcpy(new_login_salt, SO_KDF_LOGIN_PURPOSE, 32);
            rc = rng_generate(tokdata, new_login_salt + 32, 32);
            if (rc != CKR_OK) {
                TRACE_DEVEL("rng_generate failed.\n");
                goto done;
            }

            new_wrap_it = SO_KDF_WRAP_IT;
            memcpy(new_wrap_salt, SO_KDF_WRAP_PURPOSE, 32);
            rc = rng_generate(tokdata, new_wrap_salt + 32, 32);
            if (rc != CKR_OK) {
                TRACE_DEVEL("rng_generate failed.\n");
                goto done;
            }

            /* Same-PIN rejection: compare under the old salt */
            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pNewPin, ulNewLen,
                                           dat_snap.so_login_salt, 64,
                                           dat_snap.so_login_it,
                                           EVP_sha512(), 256 / 8,
                                           new_login_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 failed.\n");
                goto done;
            }
            if (CRYPTO_memcmp(old_login_key, new_login_key, 32) == 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INVALID));
                rc = CKR_PIN_INVALID;
                goto done;
            }

            /* Re-derive new login key under the fresh salt for storage */
            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pNewPin, ulNewLen,
                                           new_login_salt, 64,
                                           new_login_it, EVP_sha512(),
                                           256 / 8, new_login_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 failed.\n");
                goto done;
            }
        } else {
            rc = compute_sha1(tokdata, pNewPin, ulNewLen, new_hash_sha);
            rc |= compute_sha1(tokdata, pOldPin, ulOldLen, old_hash_sha);
            if (rc != CKR_OK) {
                TRACE_ERROR("Hash Computation Failed.\n");
                goto done;
            }
            if (CRYPTO_memcmp(old_hash_sha, new_hash_sha,
                              SHA1_HASH_SIZE) == 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INVALID));
                rc = CKR_PIN_INVALID;
                goto done;
            }
            if (CRYPTO_memcmp(so_pin_sha_snap, old_hash_sha,
                              SHA1_HASH_SIZE) != 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INCORRECT));
                rc = CKR_PIN_INCORRECT;
                goto done;
            }
            /* check that new pin is not the default */
            if (CRYPTO_memcmp(new_hash_sha, default_so_pin_sha,
                              SHA1_HASH_SIZE) == 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INVALID));
                rc = CKR_PIN_INVALID;
                goto done;
            }
        }

        if (icsf_data->slot_data->mech == ICSF_CFG_MECH_SIMPLE) {
            /* Re-wrap master key with new SO pin */
            if (get_pk_dir(tokdata, pk_dir_buf, PATH_MAX) == NULL) {
                TRACE_ERROR("pk_dir buffer overflow\n");
                rc = CKR_FUNCTION_FAILED;
                goto done;
            }
            if (ock_snprintf(fname, PATH_MAX, "%s/MK_SO", pk_dir_buf) != 0) {
                TRACE_ERROR("MK_SO buffer overflow\n");
                rc = CKR_FUNCTION_FAILED;
                goto done;
            }
            if (tokdata->version >= TOK_NEW_DATA_STORE) {
                rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pNewPin, ulNewLen,
                                               new_wrap_salt, 64,
                                               new_wrap_it, EVP_sha512(),
                                               256 / 8, new_wrap_key);
                if (rc != CKR_OK) {
                    TRACE_DEVEL("PBKDF2 for SO wrap key failed.\n");
                    goto done;
                }
                rc = secure_masterkey_v3(tokdata, tokdata->master_key,
                                         new_wrap_key, fname);
            } else {
                rc = secure_masterkey(tokdata, tokdata->master_key,
                                      AES_KEY_SIZE_256, pNewPin, ulNewLen,
                                      fname);
            }
            if (rc != CKR_OK) {
                TRACE_ERROR("Save Master Key Failed.\n");
                goto done;
            }
        }

        /* grab lock and update shared memory */
        rc = XProcLock(tokdata);
        if (rc != CKR_OK) {
            TRACE_ERROR("Process Lock Failed.\n");
            goto done;
        }

        if (tokdata->version >= TOK_NEW_DATA_STORE) {
            memcpy(dat->so_login_key, new_login_key, 32);
            memcpy(dat->so_login_salt, new_login_salt, 64);
            dat->so_login_it = new_login_it;
            memcpy(tokdata->so_wrap_key, new_wrap_key, 32);
            memcpy(dat->so_wrap_salt, new_wrap_salt, 64);
            dat->so_wrap_it = new_wrap_it;
        } else {
            memcpy(tokdata->nv_token_data->so_pin_sha, new_hash_sha,
                   SHA1_HASH_SIZE);
        }
        tokdata->nv_token_data->token_info.flags &= ~(CKF_SO_PIN_TO_BE_CHANGED);

        rc = XProcUnLock(tokdata);
        if (rc != CKR_OK) {
            TRACE_ERROR("Process Lock Failed.\n");
            goto done;
        }
    } else {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_READ_ONLY));
        rc = CKR_SESSION_READ_ONLY;
        goto done;
    }

    rc = save_token_data(tokdata, sess->session_info.slotID);
    if (rc != CKR_OK)
        TRACE_ERROR("Save Token Failed.\n");

done:
    OPENSSL_cleanse(&dat_snap, sizeof(dat_snap));
    OPENSSL_cleanse(user_pin_sha_snap, sizeof(user_pin_sha_snap));
    OPENSSL_cleanse(so_pin_sha_snap, sizeof(so_pin_sha_snap));
    OPENSSL_cleanse(new_hash_sha, sizeof(new_hash_sha));
    OPENSSL_cleanse(old_hash_sha, sizeof(old_hash_sha));
    OPENSSL_cleanse(old_login_key, sizeof(old_login_key));
    OPENSSL_cleanse(new_login_key, sizeof(new_login_key));
    OPENSSL_cleanse(new_wrap_key, sizeof(new_wrap_key));
    OPENSSL_cleanse(new_login_salt, sizeof(new_login_salt));
    OPENSSL_cleanse(new_wrap_salt, sizeof(new_wrap_salt));
    return rc;
}

LDAP *getLDAPhandle(STDLL_TokData_t * tokdata, CK_SLOT_ID slot_id)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_BYTE racfpwd[PIN_SIZE] = { 0 };
    int racflen = sizeof(racfpwd);
    char *ca_dir = NULL;
    LDAP *new_ld = NULL;
    CK_RV rc = CKR_OK, rc2;

    if (icsf_data->slot_data == NULL) {
        TRACE_ERROR("ICSF slot data not initialized.\n");
        return NULL;
    }
    /* Check if using sasl or simple auth */
    if (icsf_data->slot_data->mech == ICSF_CFG_MECH_SIMPLE) {
        TRACE_INFO("Using SIMPLE auth with slot ID: %lu\n", slot_id);
        /* get racf passwd - hold XProcLock so pkcsicsf -p cannot update
         * the RACF file concurrently and leave us reading a partial write */
        rc = XProcLock(tokdata);
        if (rc != CKR_OK) {
            TRACE_ERROR("Process Lock Failed.\n");
            goto done;
        }
        if (tokdata->version >= TOK_NEW_DATA_STORE) {
            rc = get_racf_v3(tokdata, tokdata->master_key,
                             racfpwd, &racflen);
        } else {
            rc = get_racf(tokdata, tokdata->master_key, AES_KEY_SIZE_256,
                          racfpwd, &racflen);
        }
        rc2 = XProcUnLock(tokdata);
        if (rc2 != CKR_OK) {
            TRACE_ERROR("Failed to release process lock.\n");
            if (rc == CKR_OK)
                rc = rc2;
            goto done;
        }
        if (rc != CKR_OK) {
            TRACE_DEVEL("Failed to get racf passwd.\n");
            goto done;
        }

        /* ok got the passwd, perform simple ldap bind call */
        rc = icsf_login(&new_ld, icsf_data->slot_data->uri,
                        icsf_data->slot_data->dn, (char *)racfpwd);
        if (rc != 0) {
            TRACE_DEVEL("Failed to bind to ldap server.\n");
            new_ld = NULL;
            goto done;
        }
    } else {
        TRACE_INFO("Using SASL auth with slot ID: %lu\n", slot_id);
        rc = icsf_sasl_login(&new_ld, icsf_data->slot_data->uri,
                             icsf_data->slot_data->cert_file,
                             icsf_data->slot_data->key_file,
                             icsf_data->slot_data->ca_file, ca_dir);
        if (rc != 0) {
            TRACE_DEVEL("Failed to bind to ldap server.\n");
            new_ld = NULL;
            goto done;
        }
    }

done:
    OPENSSL_cleanse(racfpwd, sizeof(racfpwd));
    return new_ld;
}

CK_RV icsf_get_handles(STDLL_TokData_t * tokdata, CK_SLOT_ID slot_id)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    struct session_state *s;

    /* Any prior sessions without an ldap descriptor, can now get one. */
    /* Lock sessions list */
    if (pthread_mutex_lock(&icsf_data->sess_list_mutex)) {
        TRACE_ERROR("Failed to lock mutex.\n");
        return CKR_FUNCTION_FAILED;
    }

    for_each_list_entry(&icsf_data->sessions, struct session_state, s,
                        sessions) {
        if (s->ld == NULL)
            s->ld = getLDAPhandle(tokdata, slot_id);
    }

    if (pthread_mutex_unlock(&icsf_data->sess_list_mutex)) {
        TRACE_ERROR("Mutex Unlock failed.\n");
        return CKR_FUNCTION_FAILED;
    }

    return CKR_OK;
}

CK_RV icsftok_open_session(STDLL_TokData_t * tokdata, SESSION * sess)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    LDAP *ld;
    struct session_state *session_state;

    /* Sanity */
    if (sess == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_ARGUMENTS_BAD));
        return CKR_FUNCTION_FAILED;
    }

    /* Add session to list */
    session_state = malloc(sizeof(struct session_state));
    if (!session_state) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        return CKR_FUNCTION_FAILED;
    }
    session_state->session_id = sess->handle;
    session_state->ld = NULL;

    if (pthread_mutex_lock(&icsf_data->sess_list_mutex)) {
        TRACE_ERROR("Failed to lock mutex.\n");
        free(session_state);
        return CKR_FUNCTION_FAILED;
    }
    /* see if user has logged in to acquire ldap handle for session.
     * pkcs#11v2.2 states that all sessions within a process have
     * same login state.
     * For SASL authentication, public sessions are supported because
     * credentials are available in the token configuration without login.
     */
    if (session_mgr_user_session_exists(tokdata) ||
        session_mgr_so_session_exists(tokdata) ||
        (icsf_data->slot_data != NULL &&
         icsf_data->slot_data->mech == ICSF_CFG_MECH_SASL)) {
        ld = getLDAPhandle(tokdata, sess->session_info.slotID);
        if (ld == NULL) {
            TRACE_DEVEL("Failed to get LDAP handle for session.\n");
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }
        /* put the new ldap handle into the session state. */
        session_state->ld = ld;
    }

    /* put new session_state into the list */
    list_insert_head(&icsf_data->sessions, &session_state->sessions);

done:
    /* Unlock */
    if (pthread_mutex_unlock(&icsf_data->sess_list_mutex)) {
        TRACE_ERROR("Mutex Unlock Failed.\n");
        rc = CKR_FUNCTION_FAILED;
    }

    if (rc != CKR_OK) {
        if (session_state->ld)
            icsf_logout(session_state->ld);
        free(session_state);
    }

    return rc;
}

/*
 * Close a session.
 *
 * Must be called with sess_list_mutex locked.
 */
static CK_RV close_session(STDLL_TokData_t * tokdata,
                           struct session_state *session_state,
                           CK_BBOOL in_fork_initializer)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    unsigned long i;
    int reason = 0;

    /*
     * Remove each session object from the ICSF server.
     * In the fork child we must not send any LDAP PDUs over the socket
     * file descriptor that the parent process is still using, so skip
     * the remote destroy entirely.  The objects will remain on the ICSF
     * server, but the parent's session is still alive and owns them.
     */
    if (!in_fork_initializer) {
        for (i = 1; i <= icsf_data->objects.size; i++) {
            struct icsf_object_mapping *mapping;

            /* Skip missing ids */
            if (!(mapping = bt_get_node_value(&icsf_data->objects, i)))
                continue;

            /* Skip object from other sessions */
            if (mapping->session_id != session_state->session_id) {
                bt_put_node_value(&icsf_data->objects, mapping);
                mapping = NULL;
                continue;
            }

            /* Skip token objects */
            if (mapping->icsf_object.id != ICSF_SESSION_OBJECT) {
                bt_put_node_value(&icsf_data->objects, mapping);
                mapping = NULL;
                continue;
            }

            if ((rc = icsf_destroy_object(session_state->ld, &reason,
                                          &mapping->icsf_object))) {
                /* Log error */
                TRACE_DEBUG("Failed to remove icsf object: %s/%lu/%c",
                            mapping->icsf_object.token_name,
                            mapping->icsf_object.sequence,
                            mapping->icsf_object.id);
                rc = icsf_to_ock_err(rc, reason);
                bt_put_node_value(&icsf_data->objects, mapping);
                mapping = NULL;
                break;
            }

            bt_put_node_value(&icsf_data->objects, mapping);
            mapping = NULL;

            /* Remove object from object list */
            bt_node_free(&icsf_data->objects, i, TRUE);
        }
        if (rc)
            return rc;
    }

    /* Log off from LDAP server */
    if (session_state->ld) {
        if (in_fork_initializer) {
            /*
             * In the fork child we must not send an LDAP Unbind PDU
             * (ldap_unbind_ext_s) because doing so would signal the
             * server to tear down the session the parent is still using.
             *
             * Close the child's copy of the socket fd before calling
             * ldap_destroy().  A plain close() on a dup'd fd only
             * decrements the kernel refcount (parent still holds it
             * open, refcount 2->1), so no TCP FIN or TLS close_notify
             * is sent - the parent's connection is left intact.
             * ldap_destroy() then frees the heap; its own close() on
             * the same fd number is a harmless EBADF no-op.
             *
             * There is no fd-reuse race between close() and
             * ldap_destroy() here: fork() produces a single-threaded
             * child (only the calling thread is cloned), so no other
             * thread can allocate a new fd in that window.
             */
            int ldap_fd = -1;

            ldap_get_option(session_state->ld, LDAP_OPT_DESC, &ldap_fd);
            if (ldap_fd >= 0)
                close(ldap_fd);
            ldap_destroy(session_state->ld);
        } else if (icsf_logout(session_state->ld)) {
            TRACE_DEVEL("Failed to disconnect from LDAP server.\n");
            return CKR_FUNCTION_FAILED;
        }
        session_state->ld = NULL;
    }

    /* Remove session - caller holds sess_list_mutex */
    list_remove(&session_state->sessions);
    if (list_is_empty(&icsf_data->sessions)) {
        if (purge_object_mapping(tokdata)) {
            TRACE_DEVEL("Failed to purge objects.\n");
            rc = CKR_FUNCTION_FAILED;
        }
    }
    free(session_state);

    return rc;
}

/*
 * Called during C_CloseSession.
 */
CK_RV icsftok_close_session(STDLL_TokData_t * tokdata, SESSION * session,
                            CK_BBOOL in_fork_initializer)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc;
    struct session_state *session_state;

    /* Get the related session_state */
    if (session == NULL
        || !(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        return CKR_SESSION_HANDLE_INVALID;
    }

    if (pthread_mutex_lock(&icsf_data->sess_list_mutex)) {
        TRACE_ERROR("Failed to lock mutex.\n");
        return CKR_FUNCTION_FAILED;
    }

    if ((rc = close_session(tokdata, session_state, in_fork_initializer)))
        TRACE_ERROR("close_session failed\n");

    if (pthread_mutex_unlock(&icsf_data->sess_list_mutex)) {
        TRACE_ERROR("Mutex Unlock Failed.\n");
        rc = CKR_FUNCTION_FAILED;
    }

    return rc;
}

/*
 * Called during C_Finalize and C_CloseAllSessions
 */
CK_RV icsftok_final(STDLL_TokData_t * tokdata, CK_BBOOL finalize,
                    CK_BBOOL in_fork_initializer)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    struct session_state *session_state;
    list_entry_t *e;

    /* Lock to add a new session in the list */
    if (pthread_mutex_lock(&icsf_data->sess_list_mutex)) {
        TRACE_ERROR("Failed to lock mutex.\n");
        return CKR_FUNCTION_FAILED;
    }

    for_each_list_entry_safe(&icsf_data->sessions, struct session_state,
                             session_state, sessions, e) {
        if ((rc = close_session(tokdata, session_state, in_fork_initializer)))
            break;
    }

    /* Unlock */
    if (pthread_mutex_unlock(&icsf_data->sess_list_mutex)) {
        TRACE_ERROR("Mutex Unlock Failed.\n");
        return CKR_FUNCTION_FAILED;
    }

    if (finalize) {
        bt_destroy(&icsf_data->objects);
        pthread_mutex_destroy(&icsf_data->sess_list_mutex);
        free(icsf_data);
        tokdata->private_data = NULL;
        free(tokdata->mech_list);
    }

    return rc;
}

CK_RV icsftok_login(STDLL_TokData_t * tokdata, SESSION * sess,
                    CK_USER_TYPE userType, CK_CHAR_PTR pPin, CK_ULONG ulPinLen)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    TOKEN_DATA_VERSION dat_snap;
    CK_RV rc = CKR_OK;
    char pk_dir_buf[PATH_MAX];
    char fname[PATH_MAX];
    CK_BYTE hash_sha[SHA1_HASH_SIZE];
    CK_BYTE login_key[32];

    UNUSED(sess);

    /*
     * Snapshot the PIN verification material from shared memory under
     * XProcLock.  The lock is released before the slow PBKDF2 computation,
     * then reacquired for the final compare so that a concurrent SC_SetPIN
     * from another process cannot overwrite the material mid-derivation.
     * The legacy SHA1 path is fast so it stays entirely under the lock.
     */
    rc = XProcLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Process Lock Failed.\n");
        return rc;
    }

    if (userType == CKU_USER) {
        if (tokdata->version >= TOK_NEW_DATA_STORE) {
            /* New format: snapshot then PBKDF2 outside the lock */
            if (!(tokdata->nv_token_data->token_info.flags &
                  CKF_USER_PIN_INITIALIZED)) {
                TRACE_ERROR("%s\n", ock_err(ERR_USER_PIN_NOT_INITIALIZED));
                rc = CKR_USER_PIN_NOT_INITIALIZED;
                goto done_locked;
            }
            dat_snap = tokdata->nv_token_data->dat;
            rc = XProcUnLock(tokdata);
            if (rc != CKR_OK) {
                TRACE_ERROR("Failed to release process lock.\n");
                return rc;
            }

            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pPin, ulPinLen,
                                           dat_snap.user_login_salt, 64,
                                           dat_snap.user_login_it,
                                           EVP_sha512(), 256 / 8, login_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 failed.\n");
                goto done_unlocked;
            }

            rc = XProcLock(tokdata);
            if (rc != CKR_OK) {
                TRACE_ERROR("Process Lock Failed.\n");
                goto done_unlocked;
            }
            if (CRYPTO_memcmp(tokdata->nv_token_data->dat.user_login_key,
                              login_key, 32) != 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INCORRECT));
                rc = CKR_PIN_INCORRECT;
                goto done_locked;
            }
            /* Load master key using PBKDF2 wrap key */
            if (icsf_data->slot_data->mech == ICSF_CFG_MECH_SIMPLE) {
                if (get_pk_dir(tokdata, pk_dir_buf, PATH_MAX) == NULL) {
                    TRACE_ERROR("pk_dir buffer overflow\n");
                    rc = CKR_FUNCTION_FAILED;
                    goto done_locked;
                }
                rc = XProcUnLock(tokdata);
                if (rc != CKR_OK) {
                    TRACE_ERROR("Failed to release process lock.\n");
                    goto done_unlocked;
                }
                if (ock_snprintf(fname, PATH_MAX, "%s/MK_USER",
                                 pk_dir_buf) != 0) {
                    TRACE_ERROR("MK_USER buffer overflow\n");
                    rc = CKR_FUNCTION_FAILED;
                    goto done_unlocked;
                }
                rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pPin, ulPinLen,
                                               dat_snap.user_wrap_salt, 64,
                                               dat_snap.user_wrap_it,
                                               EVP_sha512(), 256 / 8,
                                               tokdata->user_wrap_key);
                if (rc != CKR_OK) {
                    TRACE_DEVEL("PBKDF2 for user wrap key failed.\n");
                    goto done_unlocked;
                }
                rc = get_masterkey_v3(tokdata, tokdata->user_wrap_key, fname,
                                      tokdata->master_key);
                if (rc != CKR_OK) {
                    TRACE_DEVEL("Failed to load master key v3.\n");
                    goto done_unlocked;
                }
                goto done_unlocked;
            }
        } else {
            /* Legacy: SHA1 PIN verification - fast, stays under lock */
            rc = compute_sha1(tokdata, pPin, ulPinLen, hash_sha);
            if (rc != CKR_OK) {
                TRACE_ERROR("Hash Computation Failed.\n");
                goto done_locked;
            }
            if (CRYPTO_memcmp(tokdata->nv_token_data->user_pin_sha,
                              "00000000000000000000", SHA1_HASH_SIZE) == 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_USER_PIN_NOT_INITIALIZED));
                rc = CKR_USER_PIN_NOT_INITIALIZED;
                goto done_locked;
            }
            if (CRYPTO_memcmp(tokdata->nv_token_data->user_pin_sha, hash_sha,
                              SHA1_HASH_SIZE) != 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INCORRECT));
                rc = CKR_PIN_INCORRECT;
                goto done_locked;
            }
            if (icsf_data->slot_data->mech == ICSF_CFG_MECH_SIMPLE) {
                int mklen = sizeof(tokdata->master_key);

                if (get_pk_dir(tokdata, pk_dir_buf, PATH_MAX) == NULL) {
                    TRACE_ERROR("pk_dir buffer overflow\n");
                    rc = CKR_FUNCTION_FAILED;
                    goto done_locked;
                }
                if (ock_snprintf(fname, PATH_MAX, "%s/MK_USER",
                                 pk_dir_buf) != 0) {
                    TRACE_ERROR("MK_USER buffer overflow\n");
                    rc = CKR_FUNCTION_FAILED;
                    goto done_locked;
                }
                rc = XProcUnLock(tokdata);
                if (rc != CKR_OK) {
                    TRACE_ERROR("Failed to release process lock.\n");
                    goto done_unlocked;
                }
                rc = get_masterkey(tokdata, pPin, ulPinLen, fname,
                                   tokdata->master_key, &mklen);
                if (rc != CKR_OK) {
                    TRACE_DEVEL("Failed to load master key.\n");
                    goto done_unlocked;
                }
                goto done_unlocked;
            }
        }
    } else {
        /* SO login */
        if (tokdata->version >= TOK_NEW_DATA_STORE) {
            /* New format: snapshot then PBKDF2 outside the lock */
            dat_snap = tokdata->nv_token_data->dat;
            rc = XProcUnLock(tokdata);
            if (rc != CKR_OK) {
                TRACE_ERROR("Failed to release process lock.\n");
                return rc;
            }

            rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pPin, ulPinLen,
                                           dat_snap.so_login_salt, 64,
                                           dat_snap.so_login_it,
                                           EVP_sha512(), 256 / 8, login_key);
            if (rc != CKR_OK) {
                TRACE_DEVEL("PBKDF2 failed.\n");
                goto done_unlocked;
            }

            rc = XProcLock(tokdata);
            if (rc != CKR_OK) {
                TRACE_ERROR("Process Lock Failed.\n");
                goto done_unlocked;
            }
            if (CRYPTO_memcmp(tokdata->nv_token_data->dat.so_login_key,
                              login_key, 32) != 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INCORRECT));
                rc = CKR_PIN_INCORRECT;
                goto done_locked;
            }
            if (icsf_data->slot_data->mech == ICSF_CFG_MECH_SIMPLE) {
                if (get_pk_dir(tokdata, pk_dir_buf, PATH_MAX) == NULL) {
                    TRACE_ERROR("pk_dir buffer overflow\n");
                    rc = CKR_FUNCTION_FAILED;
                    goto done_locked;
                }
                rc = XProcUnLock(tokdata);
                if (rc != CKR_OK) {
                    TRACE_ERROR("Failed to release process lock.\n");
                    goto done_unlocked;
                }
                if (ock_snprintf(fname, PATH_MAX, "%s/MK_SO",
                                 pk_dir_buf) != 0) {
                    TRACE_ERROR("MK_SO buffer overflow\n");
                    rc = CKR_FUNCTION_FAILED;
                    goto done_unlocked;
                }
                rc = compute_PKCS5_PBKDF2_HMAC(tokdata, pPin, ulPinLen,
                                               dat_snap.so_wrap_salt, 64,
                                               dat_snap.so_wrap_it,
                                               EVP_sha512(), 256 / 8,
                                               tokdata->so_wrap_key);
                if (rc != CKR_OK) {
                    TRACE_DEVEL("PBKDF2 for SO wrap key failed.\n");
                    goto done_unlocked;
                }
                rc = get_masterkey_v3(tokdata, tokdata->so_wrap_key, fname,
                                      tokdata->master_key);
                if (rc != CKR_OK) {
                    TRACE_DEVEL("Failed to load master key v3.\n");
                    goto done_unlocked;
                }
                goto done_unlocked;
            }
        } else {
            /* Legacy: SHA1 SO PIN verification - fast, stays under lock */
            rc = compute_sha1(tokdata, pPin, ulPinLen, hash_sha);
            if (rc != CKR_OK) {
                TRACE_ERROR("Hash Computation Failed.\n");
                goto done_locked;
            }
            if (CRYPTO_memcmp(tokdata->nv_token_data->so_pin_sha, hash_sha,
                              SHA1_HASH_SIZE) != 0) {
                TRACE_ERROR("%s\n", ock_err(ERR_PIN_INCORRECT));
                rc = CKR_PIN_INCORRECT;
                goto done_locked;
            }
            if (icsf_data->slot_data->mech == ICSF_CFG_MECH_SIMPLE) {
                int mklen = sizeof(tokdata->master_key);

                if (get_pk_dir(tokdata, pk_dir_buf, PATH_MAX) == NULL) {
                    TRACE_ERROR("pk_dir buffer overflow\n");
                    rc = CKR_FUNCTION_FAILED;
                    goto done_locked;
                }
                if (ock_snprintf(fname, PATH_MAX, "%s/MK_SO",
                                 pk_dir_buf) != 0) {
                    TRACE_ERROR("MK_SO buffer overflow\n");
                    rc = CKR_FUNCTION_FAILED;
                    goto done_locked;
                }
                rc = XProcUnLock(tokdata);
                if (rc != CKR_OK) {
                    TRACE_ERROR("Failed to release process lock.\n");
                    goto done_unlocked;
                }
                rc = get_masterkey(tokdata, pPin, ulPinLen, fname,
                                   tokdata->master_key, &mklen);
                if (rc != CKR_OK) {
                    TRACE_DEVEL("Failed to load master key.\n");
                    goto done_unlocked;
                }
                goto done_unlocked;
            }
        }
    }
    /* Now that user is authenticated, can get RACF passwd and
     * establish LDAP handle for session. This will get done
     * when we call icsf_get_handles() in SC_Login().
     */
done_locked:
    if (rc == CKR_OK)
        rc = XProcUnLock(tokdata);
    else
        XProcUnLock(tokdata);
done_unlocked:
    OPENSSL_cleanse(&dat_snap, sizeof(dat_snap));
    OPENSSL_cleanse(hash_sha, sizeof(hash_sha));
    OPENSSL_cleanse(login_key, sizeof(login_key));

    return rc;
}

static CK_RV check_session_permissions(SESSION * sess, CK_ATTRIBUTE * attrs,
                                       CK_ULONG attrs_len)
{
    CK_RV rc = CKR_OK;
    /* PKCS#11 default value for CKA_TOKEN is FALSE */
    CK_BBOOL is_token_obj = FALSE;
    /* ICSF default value for CKA_PRIVATE is TRUE */
    CK_BBOOL is_priv_obj = TRUE;

    /* Get attributes values */
    find_bbool_attribute(attrs, attrs_len, CKA_TOKEN, &is_token_obj);
    find_bbool_attribute(attrs, attrs_len, CKA_PRIVATE, &is_priv_obj);

    /*
     * Check whether session has permissions to create the object, etc
     *
     * Object                  R/O      R/W      R/O     R/W    R/W
     * Type                   Public   Public    User    User   SO
     * -------------------------------------------------------------
     * Public session          R/W      R/W      R/W     R/W    R/W
     * Private session                           R/W     R/W
     * Public token            R/O      R/W      R/O     R/W    R/W
     * Private token                             R/O     R/W
     */

    if (sess->session_info.state == CKS_RO_PUBLIC_SESSION) {
        if (is_priv_obj) {
            TRACE_ERROR("%s\n", ock_err(ERR_USER_NOT_LOGGED_IN));
            rc = CKR_USER_NOT_LOGGED_IN;
            goto done;
        }
        if (is_token_obj) {
            TRACE_ERROR("%s\n", ock_err(ERR_SESSION_READ_ONLY));
            rc = CKR_SESSION_READ_ONLY;
            goto done;
        }
    }

    if (sess->session_info.state == CKS_RO_USER_FUNCTIONS) {
        if (is_token_obj) {
            TRACE_ERROR("%s\n", ock_err(ERR_SESSION_READ_ONLY));
            rc = CKR_SESSION_READ_ONLY;
            goto done;
        }
    }

    if (sess->session_info.state == CKS_RW_PUBLIC_SESSION) {
        if (is_priv_obj) {
            TRACE_ERROR("%s\n", ock_err(ERR_USER_NOT_LOGGED_IN));
            rc = CKR_USER_NOT_LOGGED_IN;
            goto done;
        }
    }

    if (sess->session_info.state == CKS_RW_SO_FUNCTIONS) {
        if (is_priv_obj) {
            TRACE_ERROR("%s\n", ock_err(ERR_USER_NOT_LOGGED_IN));
            rc = CKR_USER_NOT_LOGGED_IN;
            goto done;
        }
    }

done:
    return rc;
}

/*
 * Copy an existing object.
 */
CK_RV icsftok_copy_object(STDLL_TokData_t * tokdata,
                          SESSION * session, CK_ATTRIBUTE_PTR attrs,
                          CK_ULONG attrs_len, CK_OBJECT_HANDLE src,
                          CK_OBJECT_HANDLE_PTR dst)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    struct session_state *session_state;
    struct icsf_object_mapping *mapping_dst = NULL;
    struct icsf_object_mapping *mapping_src = NULL;
    CK_ULONG node_number;
    int reason = 0;

    CK_BBOOL is_priv;
    CK_BBOOL is_token;

    CK_ATTRIBUTE priv_attrs[] = {
        {CKA_PRIVATE, &is_priv, sizeof(is_priv)}
        ,
        {CKA_TOKEN, &is_token, sizeof(is_token)}
        ,
    };

    CK_ATTRIBUTE_PTR temp_attrs;

    rc = check_attribute_array_duplicates(attrs, attrs_len);
    if (rc != CKR_OK)
        return rc;

    /* Get session state */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Allocate structure for new object */
    if (!(mapping_dst = malloc(sizeof(*mapping_dst)))) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }

    mapping_src = bt_get_node_value(&icsf_data->objects, src);
    if (!mapping_src) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_OBJECT_HANDLE_INVALID;
        goto done;
    }

    rc = icsf_get_attribute(session_state->ld, &reason, NULL,
                            &mapping_src->icsf_object, priv_attrs, 2);
    if (rc != CKR_OK) {
        TRACE_ERROR("icsf_get_attribute failed\n");
        goto done;
    }

    if (attrs_len != 0) {
        /* looking for CKA_PRIVATE */
        temp_attrs = get_attribute_by_type(attrs, attrs_len, CKA_PRIVATE);
        if (temp_attrs != NULL) {
            priv_attrs[0].pValue = temp_attrs->pValue;
            priv_attrs[0].ulValueLen = temp_attrs->ulValueLen;
        }

        /* looking for CKA_TOKEN */
        temp_attrs = get_attribute_by_type(attrs, attrs_len, CKA_TOKEN);
        if (temp_attrs != NULL) {
            priv_attrs[1].pValue = temp_attrs->pValue;
            priv_attrs[1].ulValueLen = temp_attrs->ulValueLen;
        }
    }

    /* Check permissions based on attributes and session */
    rc = check_session_permissions(session, priv_attrs, 2);
    if (rc != CKR_OK) {
        TRACE_DEVEL("check_session_permissions failed\n");
        goto done;
    }

    /* Call ICSF service */
    rc = icsf_copy_object(session_state->ld, &reason, attrs, attrs_len,
                          &mapping_src->icsf_object, &mapping_dst->icsf_object);
    if (rc != 0) {
        TRACE_DEVEL("Failed to Copy object.\n");
        rc = icsf_to_ock_err(rc, reason);
        goto done;
    }

    /* Add info about object into session */
    if (!(node_number = bt_node_add(&icsf_data->objects, mapping_dst))) {
        TRACE_ERROR("Failed to add object to binary tree.\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }
    memcpy(&mapping_dst->strength, &mapping_src->strength,
           sizeof(struct objstrength));

    /* Use node number as handle */
    *dst = node_number;

done:
    if (mapping_src) {
        bt_put_node_value(&icsf_data->objects, mapping_src);
        mapping_src = NULL;
    }

    /* If allocated, object must be freed in case of failure */
    if (rc && mapping_dst)
        free(mapping_dst);

    return rc;
}

/*
 * ICSF only accepts EC public keys with an uncompressed EC point in
 * CKA_EC_POINT, encoded as a BER OCTET STRING.  This helper detects any
 * other encoding (compressed, hybrid, no format byte, or bare raw point)
 * and, when needed, builds a patched attribute array with a normalised
 * CKA_EC_POINT.  Call free() on *out_attrs when done if *out_attrs differs
 * from attrs.
 */
static CK_RV icsf_fixup_ec_public_key_point(CK_ATTRIBUTE_PTR attrs,
                                             CK_ULONG attrs_len,
                                             CK_ATTRIBUTE_PTR *out_attrs,
                                             CK_ULONG *out_attrs_len)
{
    CK_ULONG i;
    CK_OBJECT_CLASS obj_class = 0;
    CK_KEY_TYPE key_type = 0;
    CK_ATTRIBUTE *ec_point_attr = NULL;
    CK_ATTRIBUTE *ec_params_attr = NULL;
    CK_ULONG prime_len = 0;
    CK_BBOOL allocated = FALSE;
    CK_BYTE *unc_point = NULL;
    CK_ULONG unc_point_len = 0;
    CK_BYTE *enc_point = NULL;
    CK_ULONG enc_point_len = 0;
    CK_ATTRIBUTE_PTR new_attrs = NULL;
    CK_RV rc = CKR_OK;
    int idx;

    *out_attrs = attrs;
    *out_attrs_len = attrs_len;

    /* Scan for CKA_CLASS, CKA_KEY_TYPE, CKA_EC_PARAMS, CKA_EC_POINT */
    for (i = 0; i < attrs_len; i++) {
        switch (attrs[i].type) {
        case CKA_CLASS:
            if (attrs[i].pValue && attrs[i].ulValueLen == sizeof(CK_OBJECT_CLASS))
                obj_class = *(CK_OBJECT_CLASS *)attrs[i].pValue;
            break;
        case CKA_KEY_TYPE:
            if (attrs[i].pValue && attrs[i].ulValueLen == sizeof(CK_KEY_TYPE))
                key_type = *(CK_KEY_TYPE *)attrs[i].pValue;
            break;
        case CKA_EC_PARAMS:
            if (attrs[i].pValue && attrs[i].ulValueLen > 0)
                ec_params_attr = &attrs[i];
            break;
        case CKA_EC_POINT:
            if (attrs[i].pValue && attrs[i].ulValueLen > 0)
                ec_point_attr = &attrs[i];
            break;
        default:
            break;
        }
    }

    /* Only process EC public keys that have both EC params and EC point */
    if (obj_class != CKO_PUBLIC_KEY || key_type != CKK_EC ||
        ec_params_attr == NULL || ec_point_attr == NULL)
        return CKR_OK;

    /* Determine prime length in bytes from the curve OID */
    for (i = 0; i < NUMEC; i++) {
        if (der_ec_supported[i].data_size == ec_params_attr->ulValueLen &&
            memcmp(der_ec_supported[i].data, ec_params_attr->pValue,
                   ec_params_attr->ulValueLen) == 0) {
            prime_len = (der_ec_supported[i].prime_bits + 7) / 8;
            break;
        }
    }
    if (prime_len == 0) {
        TRACE_ERROR("EC curve not recognised, cannot fix up EC point\n");
        return CKR_CURVE_NOT_SUPPORTED;
    }

    /*
     * ec_point_uncompressed_from_public_data() accepts either a raw EC
     * point or a BER-encoded OCTET STRING wrapping one, and returns the
     * EC point in uncompressed raw form.  Pass allow_raw=TRUE so both
     * encodings are tried.
     */
    rc = ec_point_uncompressed_from_public_data(
                (CK_BYTE *)ec_point_attr->pValue, ec_point_attr->ulValueLen,
                prime_len,
                (CK_BYTE *)ec_params_attr->pValue, ec_params_attr->ulValueLen,
                TRUE, &allocated, &unc_point, &unc_point_len);
    if (rc != CKR_OK) {
        TRACE_ERROR("ec_point_uncompressed_from_public_data failed\n");
        return rc;
    }

    /*
     * If the point was not re-allocated it means ec_point_from_public_data()
     * returned a pointer into the original attribute value buffer, which
     * happens when it found a well-formed uncompressed or hybrid raw point
     * directly, or when it decoded a BER OCTET STRING whose inner value is
     * already an uncompressed/hybrid point.  In the latter case the original
     * CKA_EC_POINT is already a valid BER OCTET STRING of an uncompressed
     * point and we have nothing to do.  Detect this by checking that
     * unc_point falls within the attribute value buffer and that the
     * attribute value starts with the BER OCTET STRING tag (0x04).
     */
    if (!allocated &&
        (CK_BYTE *)ec_point_attr->pValue != NULL &&
        unc_point >= (CK_BYTE *)ec_point_attr->pValue &&
        unc_point < (CK_BYTE *)ec_point_attr->pValue + ec_point_attr->ulValueLen &&
        ((CK_BYTE *)ec_point_attr->pValue)[0] == 0x04) {
        /* Already a correctly-formed BER OCTET STRING of an uncompressed point */
        goto done;
    }

    /* Wrap the uncompressed raw point in a BER OCTET STRING */
    rc = ber_encode_OCTET_STRING(FALSE, &enc_point, &enc_point_len,
                                 unc_point, unc_point_len);
    if (rc != CKR_OK) {
        TRACE_ERROR("ber_encode_OCTET_STRING failed for EC point\n");
        goto done;
    }

    /*
     * Build a shallow copy of the attrs array, replacing only the
     * CKA_EC_POINT entry with the newly encoded value.
     */
    new_attrs = malloc(attrs_len * sizeof(CK_ATTRIBUTE));
    if (new_attrs == NULL) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    memcpy(new_attrs, attrs, attrs_len * sizeof(CK_ATTRIBUTE));

    /* Find the index of CKA_EC_POINT in the copy and patch it */
    idx = -1;
    for (i = 0; i < attrs_len; i++) {
        if (new_attrs[i].type == CKA_EC_POINT) {
            idx = (int)i;
            break;
        }
    }
    /* idx is guaranteed to be valid since we found ec_point_attr above */
    new_attrs[idx].pValue = enc_point;
    new_attrs[idx].ulValueLen = enc_point_len;
    enc_point = NULL;           /* ownership transferred to new_attrs slot */

    *out_attrs = new_attrs;
    *out_attrs_len = attrs_len;
    new_attrs = NULL;

done:
    if (allocated && unc_point != NULL)
        free(unc_point);
    if (enc_point != NULL)
        free(enc_point);
    if (new_attrs != NULL)
        free(new_attrs);

    return rc;
}

/*
 * Create a new object.
 */
CK_RV icsftok_create_object(STDLL_TokData_t * tokdata, SESSION * session,
                            CK_ATTRIBUTE_PTR attrs, CK_ULONG attrs_len,
                            CK_OBJECT_HANDLE_PTR handle)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    struct session_state *session_state;
    struct icsf_object_mapping *mapping;
    CK_ULONG node_number;
    char token_name[sizeof(tokdata->nv_token_data->token_info.label) + 1];
    int reason = 0;
    struct icsf_policy_attr pattr = { 0 };
    CK_ATTRIBUTE_PTR send_attrs = NULL;
    CK_ULONG send_attrs_len = 0;
    CK_ULONG k;

    rc = check_attribute_array_duplicates(attrs, attrs_len);
    if (rc != CKR_OK)
        return rc;

    /* Check permissions based on attributes and session */
    rc = check_session_permissions(session, attrs, attrs_len);
    if (rc != CKR_OK)
        return rc;

    /* Copy token name from shared memory */
    rc = XProcLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get process lock.\n");
        return rc;
    }

    strunpad(token_name, (const char *)tokdata->nv_token_data->token_info.label,
             sizeof(tokdata->nv_token_data->token_info.label), ' ');

    rc = XProcUnLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to release process lock.\n");
        return rc;
    }

    /* Allocate structure to keep ICSF object information */
    if (!(mapping = malloc(sizeof(*mapping)))) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        return CKR_HOST_MEMORY;
    }
    memset(mapping, 0, sizeof(struct icsf_object_mapping));
    mapping->session_id = session->handle;

    /* Get session state */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /*
     * ICSF requires CKA_EC_POINT to be a BER-encoded OCTET STRING
     * containing an uncompressed EC point (0x04 || X || Y).  Normalise
     * the point before sending it to ICSF if the caller supplied it in
     * compressed, hybrid, or bare (no format byte) form.
     */
    rc = icsf_fixup_ec_public_key_point(attrs, attrs_len,
                                        &send_attrs, &send_attrs_len);
    if (rc != CKR_OK) {
        TRACE_DEVEL("icsf_fixup_ec_public_key_point failed\n");
        goto done;
    }

    /* Call ICSF service */
    if ((rc = icsf_create_object(session_state->ld, &reason, token_name,
                                 send_attrs, send_attrs_len,
                                 &mapping->icsf_object))) {
        TRACE_DEVEL("icsf_create_object failed\n");
        rc = icsf_to_ock_err(rc, reason);
        goto done;
    }
    /* Policy check */
    pattr.ld = session_state->ld;
    pattr.icsf_object = &mapping->icsf_object;
    rc = tokdata->policy->store_object_strength(tokdata->policy,
                                                &mapping->strength,
                                                icsf_policy_get_attr, &pattr,
                                                icsf_policy_free_attr, session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: Object too weak\n");
        goto done;
    }

    /* Add info about object into session */
    if (!(node_number = bt_node_add(&icsf_data->objects, mapping))) {
        TRACE_ERROR("Failed to add object to binary tree.\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /* Use node number as handle */
    *handle = node_number;

done:
    /* Free the patched attribute array if a new one was allocated */
    if (send_attrs != NULL && send_attrs != attrs) {
        /*
         * The enc_point buffer was placed into send_attrs[idx].pValue.
         * We need to free it before freeing the array itself.  Find it
         * by walking the array for the CKA_EC_POINT slot whose pValue
         * differs from the original.
         */
        for (k = 0; k < send_attrs_len; k++) {
            if (send_attrs[k].type == CKA_EC_POINT &&
                send_attrs[k].pValue != NULL &&
                (k >= attrs_len ||
                 send_attrs[k].pValue != attrs[k].pValue))
                free(send_attrs[k].pValue);
        }
        free(send_attrs);
    }

    /* If allocated, object must be freed in case of failure */
    if (rc && mapping)
        free(mapping);

    return rc;
}

/*
 * Check if attribute values are valid and add default values for missing ones.
 *
 * It returns a new allocated array that must be freed with
 * free_attribute_array().
 */
static CK_RV check_key_attributes(CK_ULONG class, CK_ULONG key_type,
                                  CK_ATTRIBUTE_PTR attrs, CK_ULONG attrs_len,
                                  CK_ATTRIBUTE_PTR * p_attrs,
                                  CK_ULONG * p_attrs_len)
{

    CK_RV rc;
    CK_ULONG i;
    CK_ULONG check_types[] = { CKA_CLASS, CKA_KEY_TYPE };
    CK_ULONG *check_values[] = { &class, &key_type };

    if ((rc = dup_attribute_array(attrs, attrs_len, p_attrs, p_attrs_len)))
        return rc;

    for (i = 0; i < sizeof(check_types) / sizeof(*check_types); i++) {
        /* Search for the attribute */
        CK_ATTRIBUTE_PTR attr = get_attribute_by_type(*p_attrs,
                                                      *p_attrs_len,
                                                      check_types[i]);
        if (attr) {
            /* Check the expected value */
            if (*((CK_ULONG *) attr->pValue) != *check_values[i]) {
                TRACE_ERROR("%s\n", ock_err(ERR_ATTRIBUTE_VALUE_INVALID));
                rc = CKR_ATTRIBUTE_VALUE_INVALID;
                goto cleanup;
            }
        } else {
            /* Add default value */
            rc = add_to_attribute_array(p_attrs, p_attrs_len,
                                        check_types[i],
                                        (CK_BYTE *) check_values[i],
                                        sizeof(*check_values[i]));
            if (rc)
                goto cleanup;
        }
    }

    rc = CKR_OK;

cleanup:
    if (rc) {
        free_attribute_array(*p_attrs, *p_attrs_len);
        *p_attrs = NULL;
        *p_attrs_len = 0;
    }

    return rc;
}

/*
 * Get the type of the key that must be generated based on given mechanism.
 *
 * This functions is used by both symmetric and asymmetric key generation
 * functions.
 */
static CK_ULONG get_generate_key_type(CK_MECHANISM_PTR mech)
{
    switch (mech->mechanism) {
        /* Symmetric keys */
    case CKM_AES_KEY_GEN:
        return CKK_AES;
    case CKM_DES_KEY_GEN:
        return CKK_DES;
    case CKM_DES2_KEY_GEN:
        return CKK_DES2;
    case CKM_DES3_KEY_GEN:
        return CKK_DES3;
    case CKM_SSL3_PRE_MASTER_KEY_GEN:
    case CKM_TLS_PRE_MASTER_KEY_GEN:
        return CKK_GENERIC_SECRET;
        /* Asymmetric keys */
    case CKM_RSA_PKCS_KEY_PAIR_GEN:
        return CKK_RSA;
    case CKM_DSA_KEY_PAIR_GEN:
        return CKK_DSA;
    case CKM_DH_PKCS_KEY_PAIR_GEN:
    case CKM_DH_PKCS_DERIVE:
        return CKK_DH;
    case CKM_EC_KEY_PAIR_GEN:
        return CKK_EC;
    case CKM_SSL3_MASTER_KEY_DERIVE:
    case CKM_SSL3_KEY_AND_MAC_DERIVE:
    case CKM_TLS_KEY_AND_MAC_DERIVE:
    case CKM_GENERIC_SECRET_KEY_GEN:
        return CKK_GENERIC_SECRET;
    }

    return -1;
}

/*
 * Generate a key pair.
 */
CK_RV icsftok_generate_key_pair(STDLL_TokData_t * tokdata, SESSION * session,
                                CK_MECHANISM_PTR mech,
                                CK_ATTRIBUTE_PTR pub_attrs,
                                CK_ULONG pub_attrs_len,
                                CK_ATTRIBUTE_PTR priv_attrs,
                                CK_ULONG priv_attrs_len,
                                CK_OBJECT_HANDLE_PTR p_pub_key,
                                CK_OBJECT_HANDLE_PTR p_priv_key)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc;
    char token_name[sizeof(tokdata->nv_token_data->token_info.label) + 1];
    struct session_state *session_state;
    struct icsf_object_mapping *pub_key_mapping = NULL;
    struct icsf_object_mapping *priv_key_mapping = NULL;
    int reason = 0;
    int pub_node_number, priv_node_number;
    CK_ATTRIBUTE_PTR new_pub_attrs = NULL;
    CK_ULONG new_pub_attrs_len = 0;
    CK_ATTRIBUTE_PTR new_priv_attrs = NULL;
    CK_ULONG new_priv_attrs_len = 0;
    CK_ULONG key_type;
    struct icsf_policy_attr pattr = { 0 };

    rc = check_attribute_array_duplicates(pub_attrs, pub_attrs_len);
    if (rc != CKR_OK)
        return rc;

    rc = check_attribute_array_duplicates(priv_attrs, priv_attrs_len);
    if (rc != CKR_OK)
        return rc;

    /* Check and set default attributes based on mech */
    if ((key_type = get_generate_key_type(mech)) == (CK_ULONG)-1) {
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
        goto done;
    }
    rc = check_key_attributes(CKO_PUBLIC_KEY, key_type, pub_attrs,
                              pub_attrs_len, &new_pub_attrs,
                              &new_pub_attrs_len);
    if (rc != CKR_OK)
        goto done;

    rc = check_key_attributes(CKO_PRIVATE_KEY, key_type, priv_attrs,
                              priv_attrs_len, &new_priv_attrs,
                              &new_priv_attrs_len);
    if (rc != CKR_OK)
        goto done;

    /* Check permissions based on attributes and session */
    rc = check_session_permissions(session, new_pub_attrs, new_pub_attrs_len);
    if (rc != CKR_OK)
        goto done;
    rc = check_session_permissions(session, new_priv_attrs, new_priv_attrs_len);
    if (rc != CKR_OK)
        goto done;

    /* Get session state */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Copy token name from shared memory */
    rc = XProcLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get process lock.\n");
        goto done;
    }

    strunpad(token_name, (const char *)tokdata->nv_token_data->token_info.label,
             sizeof(tokdata->nv_token_data->token_info.label), ' ');

    rc = XProcUnLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to release process lock.\n");
        goto done;
    }

    /* Allocate structure to keep ICSF objects information */
    if (!(pub_key_mapping = malloc(sizeof(*pub_key_mapping))) ||
        !(priv_key_mapping = malloc(sizeof(*priv_key_mapping)))) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }

    /* Call ICSF service */
    if ((rc = icsf_generate_key_pair(session_state->ld, &reason, token_name,
                                     new_pub_attrs, new_pub_attrs_len,
                                     new_priv_attrs, new_priv_attrs_len,
                                     &pub_key_mapping->icsf_object,
                                     &priv_key_mapping->icsf_object))) {
        TRACE_DEVEL("icsf_generate_key_pair failed\n");
        rc = icsf_to_ock_err(rc, reason);
        goto done;
    }
    pattr.ld = session_state->ld;
    pattr.icsf_object = &pub_key_mapping->icsf_object;
    rc = tokdata->policy->store_object_strength(tokdata->policy,
                                                &pub_key_mapping->strength,
                                                icsf_policy_get_attr, &pattr,
                                                icsf_policy_free_attr, session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: Public key too weak\n");
        goto done;
    }
    pattr.icsf_object = &priv_key_mapping->icsf_object;
    rc = tokdata->policy->store_object_strength(tokdata->policy,
                                                &priv_key_mapping->strength,
                                                icsf_policy_get_attr, &pattr,
                                                icsf_policy_free_attr, session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: Private key too weak\n");
        goto done;
    }

    /* Add info about objects into session */
    if (!(pub_node_number = bt_node_add(&icsf_data->objects, pub_key_mapping)) ||
        !(priv_node_number = bt_node_add(&icsf_data->objects, priv_key_mapping))) {
        TRACE_ERROR("Failed to add object to binary tree.\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /* Use node numbers as handles */
    *p_pub_key = pub_node_number;
    *p_priv_key = priv_node_number;

done:
    if (rc == CKR_OK && tokdata->statistics->increment_func != NULL)
        tokdata->statistics->increment_func(tokdata->statistics,
                                            session->session_info.slotID,
                                            mech,
                                            priv_key_mapping->strength.strength);

    free_attribute_array(new_pub_attrs, new_pub_attrs_len);
    free_attribute_array(new_priv_attrs, new_priv_attrs_len);

    /* Object mappings must be freed in case of failure */
    if (rc && pub_key_mapping)
        free(pub_key_mapping);
    if (rc && priv_key_mapping)
        free(priv_key_mapping);

    return rc;
}

/*
 * Generate a symmetric key.
 */
CK_RV icsftok_generate_key(STDLL_TokData_t * tokdata, SESSION * session,
                           CK_MECHANISM_PTR mech, CK_ATTRIBUTE_PTR attrs,
                           CK_ULONG attrs_len, CK_OBJECT_HANDLE_PTR handle)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    struct session_state *session_state;
    struct icsf_object_mapping *mapping = NULL;
    CK_ULONG node_number;
    char token_name[sizeof(tokdata->nv_token_data->token_info.label) + 1];
    CK_ATTRIBUTE_PTR new_attrs = NULL;
    CK_ULONG new_attrs_len = 0;
    CK_ULONG class = CKO_SECRET_KEY;
    CK_ULONG key_type = 0;
    int reason = 0;
    struct icsf_policy_attr pattr = { 0 };

    rc = check_attribute_array_duplicates(attrs, attrs_len);
    if (rc != CKR_OK)
        return rc;

    /* Check attributes */
    if ((key_type = get_generate_key_type(mech)) == (CK_ULONG)-1) {
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
        goto done;
    }

    rc = check_key_attributes(class, key_type, attrs, attrs_len, &new_attrs,
                              &new_attrs_len);
    if (rc != CKR_OK)
        goto done;

    /* Check permissions based on attributes and session */
    rc = check_session_permissions(session, new_attrs, new_attrs_len);
    if (rc != CKR_OK)
        goto done;

    /* Copy token name from shared memory */
    rc = XProcLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get process lock.\n");
        goto done;
    }

    strunpad(token_name, (const char *)tokdata->nv_token_data->token_info.label,
             sizeof(tokdata->nv_token_data->token_info.label), ' ');

    rc = XProcUnLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to release process lock.\n");
        goto done;
    }

    /* Allocate structure to keep ICSF object information */
    if (!(mapping = malloc(sizeof(*mapping)))) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        goto done;
    }
    memset(mapping, 0, sizeof(struct icsf_object_mapping));
    mapping->session_id = session->handle;

    /* Get session state */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Call ICSF service */
    if ((rc = icsf_generate_secret_key(session_state->ld, &reason, token_name,
                                       mech, new_attrs, new_attrs_len,
                                       &mapping->icsf_object))) {
        TRACE_DEVEL("icsf_generate_secret_key failed\n");
        rc = icsf_to_ock_err(rc, reason);
        goto done;
    }
    pattr.ld = session_state->ld;
    pattr.icsf_object = &mapping->icsf_object;
    rc = tokdata->policy->store_object_strength(tokdata->policy,
                                                &mapping->strength,
                                                icsf_policy_get_attr, &pattr,
                                                icsf_policy_free_attr, session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: Public key too weak\n");
        goto done;
    }

    /* Add info about object into session */
    if (!(node_number = bt_node_add(&icsf_data->objects, mapping))) {
        TRACE_ERROR("Failed to add object to binary tree.\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /* Use node number as handle */
    *handle = node_number;

done:
    if (rc == CKR_OK && tokdata->statistics->increment_func != NULL &&
        mapping != NULL)
        tokdata->statistics->increment_func(tokdata->statistics,
                                            session->session_info.slotID,
                                            mech, mapping->strength.strength);

    if (new_attrs)
        free_attribute_array(new_attrs, new_attrs_len);

    /* If allocated, object must be freed in case of failure */
    if (rc && mapping)
        free(mapping);

    return rc;
}

static void icsf_multi_part_ctx_free(STDLL_TokData_t *tokdata,
                                     SESSION *sess,
                                     CK_BYTE *context,
                                     CK_ULONG context_len)
{
    struct icsf_multi_part_context *multi_part_ctx =
        (struct icsf_multi_part_context *) context;

    UNUSED(tokdata);
    UNUSED(sess);
    UNUSED(context_len);

    if (!multi_part_ctx)
        return;

    if (multi_part_ctx->data) {
        OPENSSL_cleanse(multi_part_ctx->data, multi_part_ctx->data_len);
        free(multi_part_ctx->data);
        multi_part_ctx->data = NULL;
    }
    OPENSSL_cleanse(multi_part_ctx, sizeof(*multi_part_ctx));
    free(multi_part_ctx);
}

/*
 * Free all data pointed by an encryption context and set everything to zero.
 */
static void free_encr_ctx(ENCR_DECR_CONTEXT * encr_ctx)
{
    struct icsf_multi_part_context *multi_part_ctx;

    if (!encr_ctx)
        return;

    /* Initialize encryption context */
    multi_part_ctx = (struct icsf_multi_part_context *) encr_ctx->context;
    if (multi_part_ctx) {
        if (multi_part_ctx->data) {
            OPENSSL_cleanse(multi_part_ctx->data, multi_part_ctx->data_len);
            free(multi_part_ctx->data);
        }
        OPENSSL_cleanse(multi_part_ctx, sizeof(*multi_part_ctx));
        free(multi_part_ctx);
    }
    if (encr_ctx->mech.pParameter)
        free(encr_ctx->mech.pParameter);
    memset(encr_ctx, 0, sizeof(*encr_ctx));
}

/*
 * Return if the algorithm used by a mechanism is asymmetric or symmetric.
 */
static CK_RV get_crypt_type(CK_MECHANISM_PTR mech, int *p_symmetric)
{
    switch (mech->mechanism) {
    case CKM_AES_ECB:
    case CKM_AES_CBC:
    case CKM_AES_CBC_PAD:
    case CKM_DES_ECB:
    case CKM_DES_CBC:
    case CKM_DES_CBC_PAD:
    case CKM_DES3_ECB:
    case CKM_DES3_CBC:
    case CKM_DES3_CBC_PAD:
        *p_symmetric = 1;
        break;
    case CKM_RSA_PKCS:
    case CKM_RSA_X_509:
        *p_symmetric = 0;
        break;
    default:
        return CKR_MECHANISM_INVALID;
    }

    return CKR_OK;
}

/**
 * Validate mechanism parameter length here for the applicable
 * encryption/decryption mechanisms supported by icsf token
 */
static CK_RV validate_mech_parameters(CK_MECHANISM_PTR mech)
{
    CK_RV rc = CKR_OK;
    size_t expected_block_size = 0;

    /* Verify the mechanisms that has a parameter length
     * specification per pkcs11#v2.2 spec
     * */
    switch (mech->mechanism) {
    case CKM_DES_CBC:
    case CKM_DES_CBC_PAD:
    case CKM_DES3_CBC:
    case CKM_DES3_CBC_PAD:
    case CKM_AES_CBC:
    case CKM_AES_CBC_PAD:
        /* Get the expected block size. This check needs to be here as
         * CKM_RSA_X_509 and CKM_RSA_PKCS does not have a block size */
        if ((rc = icsf_block_size(mech->mechanism, &expected_block_size)))
            return rc;

        if (mech->ulParameterLen != expected_block_size) {
            TRACE_ERROR("Invalid mechanism parameter length: %lu "
                        "(expected %lu)\n",
                        (unsigned long) mech->ulParameterLen,
                        (unsigned long) expected_block_size);
            return CKR_MECHANISM_PARAM_INVALID;
        }
        break;
    case CKM_DES_ECB:
    case CKM_DES3_ECB:
    case CKM_RSA_X_509:
    case CKM_RSA_PKCS:
    case CKM_AES_ECB:
        if (mech->ulParameterLen != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }
        break;
    default:
        /** Encryption/decryption mechanism not supported by icsf token */
        TRACE_ERROR("icsf invalid mechanism %lu\n", mech->mechanism);
        return CKR_MECHANISM_INVALID;
    }

    return rc;
}


/*
 * Initialize an encryption operation.
 */
CK_RV icsftok_encrypt_init(STDLL_TokData_t * tokdata,
                           SESSION * session, CK_MECHANISM_PTR mech,
                           CK_OBJECT_HANDLE key)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    ENCR_DECR_CONTEXT *encr_ctx = &session->encr_ctx;
    struct icsf_multi_part_context *multi_part_ctx = NULL;
    size_t block_size = 0;
    int symmetric = 0;
    struct icsf_object_mapping *mapping = NULL;

    /* Check session */
    if (!get_session_state(tokdata, session->handle)) {
        rc = CKR_SESSION_HANDLE_INVALID;
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        goto done;
    }

    /* Get algorithm type */
    if ((rc = get_crypt_type(mech, &symmetric)))
        goto done;

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, key))) {
        rc = CKR_KEY_HANDLE_INVALID;
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        goto done;
    }
    rc = tokdata->policy->is_mech_allowed(tokdata->policy, mech,
                                          &mapping->strength,
                                          POLICY_CHECK_ENCRYPT,
                                          session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: encrypt init\n");
        goto done;
    }

        /** validate the mechanism parameter length here */
    if ((rc = validate_mech_parameters(mech)))
        goto done;

    /* Initialize encryption context */
    free_encr_ctx(encr_ctx);
    encr_ctx->key = key;
    encr_ctx->active = TRUE;
    encr_ctx->multi = FALSE;

    /* Copy mechanism */
    if (mech->pParameter == NULL || mech->ulParameterLen == 0) {
        encr_ctx->mech.ulParameterLen = 0;
        encr_ctx->mech.pParameter = NULL;
    } else {
        encr_ctx->mech.pParameter = malloc(mech->ulParameterLen);
        if (!encr_ctx->mech.pParameter) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rc = CKR_HOST_MEMORY;
            goto done;
        }
        encr_ctx->mech.ulParameterLen = mech->ulParameterLen;
        memcpy(encr_ctx->mech.pParameter, mech->pParameter,
               mech->ulParameterLen);
    }
    encr_ctx->mech.mechanism = mech->mechanism;

    /*
     * Asymmetric algorithms don't support multi-part and then there's no
     * need to allocate context.
     */
    if (!symmetric)
        goto done;

    /* Allocate context for multi-part operations */
    if (!(multi_part_ctx = malloc(sizeof(*multi_part_ctx)))) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    encr_ctx->context = (void *) multi_part_ctx;

    /* Chained data has always a fixed length */
    memset(multi_part_ctx, 0, sizeof(*multi_part_ctx));

    encr_ctx->context_free_func = icsf_multi_part_ctx_free;
    encr_ctx->state_unsaveable = TRUE;

    /* Check mechanism and get block size */
    rc = icsf_block_size(mech->mechanism, &block_size);
    if (rc != CKR_OK)
        goto done;

    /*
     * data is used to retain data until at least the block size is reached.
     */
    multi_part_ctx->data_len = block_size;
    multi_part_ctx->data = malloc(multi_part_ctx->data_len);
    if (!multi_part_ctx->data) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }

done:
    if (rc == CKR_OK && mapping != NULL &&
        tokdata->statistics->increment_func != NULL)
        tokdata->statistics->increment_func(tokdata->statistics,
                                            session->session_info.slotID,
                                            mech, mapping->strength.strength);

    if (rc != CKR_OK)
        free_encr_ctx(encr_ctx);
    bt_put_node_value(&icsf_data->objects, mapping);
    mapping = NULL;

    return rc;
}

/*
 * Encrypt data and finalize an encryption operation.
 */
CK_RV icsftok_encrypt(STDLL_TokData_t * tokdata,
                      SESSION * session, CK_BYTE_PTR input_data,
                      CK_ULONG input_data_len, CK_BYTE_PTR output_data,
                      CK_ULONG_PTR p_output_data_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    CK_BBOOL is_length_only = (output_data == NULL);
    ENCR_DECR_CONTEXT *encr_ctx = &session->encr_ctx;
    struct session_state *session_state;
    struct icsf_object_mapping *mapping = NULL;
    char chain_data[ICSF_CHAINING_DATA_LEN] = { 0, };
    size_t chain_data_len = sizeof(chain_data), output_data_len;
    int reason = 0;
    int symmetric = 0;

    /* Get algorithm type */
    if ((rc = get_crypt_type(&encr_ctx->mech, &symmetric)))
        goto done;

    /* Check if there's a multi-part encryption in progress */
    if (encr_ctx->multi) {
        TRACE_ERROR("%s\n", ock_err(ERR_OPERATION_ACTIVE));
        rc = CKR_OPERATION_ACTIVE;
        goto done;
    }

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, encr_ctx->key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }

    /* Encrypt data using remote token. */
    output_data_len = *p_output_data_len;
    if (symmetric) {
        rc = icsf_secret_key_encrypt(session_state->ld, &reason,
                                     &mapping->icsf_object,
                                     &encr_ctx->mech,
                                     ICSF_CHAINING_ONLY, (char *)input_data,
                                     input_data_len, (char *)output_data,
                                     &output_data_len, chain_data,
                                     &chain_data_len);
    } else {
        rc = icsf_public_key_verify(session_state->ld, &reason, TRUE,
                                    &mapping->icsf_object,
                                    &encr_ctx->mech, (char *)input_data,
                                    input_data_len, (char *)output_data,
                                    &output_data_len);
    }
    *p_output_data_len = output_data_len;
    if (rc) {
        if (reason == ICSF_REASON_OUTPUT_PARAMETER_TOO_SHORT) {
            if (is_length_only) {
                /*
                 * Parameter too short is not a problem when
                 * querying the expect output size.
                 */
                rc = CKR_OK;
            } else {
                TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
                rc = CKR_BUFFER_TOO_SMALL;
            }
        } else {
            TRACE_ERROR("Failed to encrypt data. reason = %d\n", reason);
            rc = icsf_to_ock_err(rc, reason);
        }
        goto done;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }

    if (rc != CKR_BUFFER_TOO_SMALL && !(rc == CKR_OK && is_length_only))
        free_encr_ctx(encr_ctx);

    return rc;
}

/*
 * Multi-part encryption.
 */
CK_RV icsftok_encrypt_update(STDLL_TokData_t * tokdata,
                             SESSION * session, CK_BYTE_PTR input_part,
                             CK_ULONG input_part_len, CK_BYTE_PTR output_part,
                             CK_ULONG_PTR p_output_part_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    CK_BBOOL is_length_only = (output_part == NULL);
    ENCR_DECR_CONTEXT *encr_ctx = &session->encr_ctx;
    struct icsf_multi_part_context *multi_part_ctx;
    struct session_state *session_state;
    struct icsf_object_mapping *mapping = NULL;
    char chain_data[ICSF_CHAINING_DATA_LEN] = { 0, };
    size_t chain_data_len = sizeof(chain_data), output_part_len;
    CK_ULONG total, remaining;
    char *buffer = NULL;
    int chaining;
    int reason = 0;
    int symmetric = 0;

    /* Multi-part is not supported for asymmetric algorithms. */
    if ((rc = get_crypt_type(&encr_ctx->mech, &symmetric)))
        goto done;
    if (!symmetric) {
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
        goto done;
    }

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, encr_ctx->key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }

    multi_part_ctx = (struct icsf_multi_part_context *) encr_ctx->context;

    /* Define the type of the call */
    switch (encr_ctx->mech.mechanism) {
    case CKM_DES_ECB:
    case CKM_DES3_ECB:
    case CKM_AES_ECB:
        /* ICSF just support the chaining mode ONLY for ECB. */
        chaining = ICSF_CHAINING_ONLY;
        break;
    default:
        if (multi_part_ctx->initiated) {
            chaining = ICSF_CHAINING_CONTINUE;
            memcpy(chain_data, multi_part_ctx->chain_data, chain_data_len);
        } else {
            chaining = ICSF_CHAINING_INITIAL;
        }
    }

    /*
     * Data needs to be sent to ICSF in chucks with size that is multiple of
     * block size. Any remaining data is kept in the multi-part context and
     * can be sent in a further call of the update function or when the
     * finalize function is called.
     */
    if (input_part_len > SIZE_MAX - multi_part_ctx->used_data_len) {
        TRACE_ERROR("Input length overflow.\n");
        rc = CKR_DATA_LEN_RANGE;
        goto done;
    }
    total = multi_part_ctx->used_data_len + input_part_len;
    remaining = total % multi_part_ctx->data_len;

    /*
     * If there's no enough data to make a call, skip it.
     */
    if (total < multi_part_ctx->data_len) {
        *p_output_part_len = 0;
        goto keep_remaining_data;
    }

    /*
     * The data to be encrypted should have length that is multiple of the
     * block size. It is composed by data kept in the multi-part context
     * concatenated with part of the data given.
     */
    if (!(buffer = malloc(total - remaining))) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    memcpy(buffer, multi_part_ctx->data, multi_part_ctx->used_data_len);
    if (input_part_len > remaining)
        memcpy(buffer + multi_part_ctx->used_data_len, input_part,
               input_part_len - remaining);

    /* Encrypt data using remote token. */
    output_part_len = *p_output_part_len;
    rc = icsf_secret_key_encrypt(session_state->ld, &reason,
                                 &mapping->icsf_object,
                                 &encr_ctx->mech, chaining,
                                 buffer, total - remaining,
                                 (char *)output_part, &output_part_len,
                                 chain_data, &chain_data_len);
    *p_output_part_len = output_part_len;
    if (rc) {
        if (reason == ICSF_REASON_OUTPUT_PARAMETER_TOO_SHORT) {
            if (is_length_only) {
                /*
                 * Parameter too short is not a problem when
                 * querying the expect output size.
                 */
                rc = CKR_OK;
            } else {
                TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
                rc = CKR_BUFFER_TOO_SMALL;
            }
        } else {
            TRACE_DEVEL("Failed to encrypt data. reason = %d\n", reason);
            rc = icsf_to_ock_err(rc, reason);
        }
        goto done;
    }

    /** If this is the first block for multi-part operation, also set
     *  the encr_ctx->context_len here. This is needed for
     *  C_GetOperationState to work correctly */
    if (!multi_part_ctx->initiated)
        encr_ctx->context_len = sizeof(*multi_part_ctx);

    /*
     * When blocks are sent it's necessary to keep the chain data returned
     * to be used in a subsequent call.
     */
    if (!is_length_only) {
        /* Copy chain data into context */
        memcpy(multi_part_ctx->chain_data, chain_data, chain_data_len);

        /* Mark multi-part operation as initiated */
        multi_part_ctx->initiated = TRUE;

        /* Mark the multi-part operation in encr_ctx */
        encr_ctx->multi = TRUE;

        /* Data stored in cache was used */
        multi_part_ctx->used_data_len = 0;
    }

keep_remaining_data:
    /* Keep the remaining data to a next call */
    if (!is_length_only) {
        /* Copy remaining part of input_part into context */
        if (total < multi_part_ctx->data_len) {
            if (input_part_len > 0)
                memcpy(multi_part_ctx->data +
                       multi_part_ctx->used_data_len, input_part,
                       input_part_len);
        } else {
            memcpy(multi_part_ctx->data,
                   input_part + input_part_len - remaining, remaining);
        }
        multi_part_ctx->used_data_len = remaining;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }

    /* Free resources */
    if (buffer)
        free(buffer);

    if (rc != CKR_OK && rc != CKR_BUFFER_TOO_SMALL)
        free_encr_ctx(encr_ctx);

    return rc;
}

/*
 * Finalize a multi-part encryption.
 */
CK_RV icsftok_encrypt_final(STDLL_TokData_t * tokdata,
                            SESSION * session, CK_BYTE_PTR output_part,
                            CK_ULONG_PTR p_output_part_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    CK_BBOOL is_length_only = (output_part == NULL);
    ENCR_DECR_CONTEXT *encr_ctx = &session->encr_ctx;
    struct icsf_multi_part_context *multi_part_ctx;
    struct session_state *session_state;
    struct icsf_object_mapping *mapping = NULL;
    char chain_data[ICSF_CHAINING_DATA_LEN] = { 0, };
    size_t chain_data_len = sizeof(chain_data), output_part_len;
    int chaining;
    int reason = 0;
    int symmetric = 0;

    /* Multi-part is not supported for asymmetric algorithms. */
    if ((rc = get_crypt_type(&encr_ctx->mech, &symmetric)))
        goto done;
    if (!symmetric) {
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
        goto done;
    }

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, encr_ctx->key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }

    /* Define the type of the call */
    multi_part_ctx = (struct icsf_multi_part_context *) encr_ctx->context;
    switch (encr_ctx->mech.mechanism) {
    case CKM_DES_ECB:
    case CKM_DES3_ECB:
    case CKM_AES_ECB:
        /*
         * When not using a chained algorithm and there's no remaining
         * data, don't call ICSF.
         */
        *p_output_part_len = 0;
        if (!multi_part_ctx->used_data_len)
            goto done;

        /* ICSF just support the chaining mode ONLY for ECB. */
        chaining = ICSF_CHAINING_ONLY;
        break;
    default:
        if (multi_part_ctx->initiated) {
            chaining = ICSF_CHAINING_FINAL;
            memcpy(chain_data, multi_part_ctx->chain_data, chain_data_len);
        } else {
            chaining = ICSF_CHAINING_ONLY;
        }
    }

    /*
     * Encrypt data using remote token.
     *
     * All the data in multi-part context should be sent.
     */
    output_part_len = *p_output_part_len;
    rc = icsf_secret_key_encrypt(session_state->ld, &reason,
                                 &mapping->icsf_object,
                                 &encr_ctx->mech, chaining,
                                 multi_part_ctx->data,
                                 multi_part_ctx->used_data_len,
                                 (char *)output_part, &output_part_len,
                                 chain_data, &chain_data_len);
    *p_output_part_len = output_part_len;
    if (rc) {
        if (reason == ICSF_REASON_OUTPUT_PARAMETER_TOO_SHORT) {
            if (is_length_only) {
                /*
                 * Parameter too short is not a problem when
                 * querying the expect output size.
                 */
                rc = CKR_OK;
            } else {
                TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
                rc = CKR_BUFFER_TOO_SMALL;
            }
        } else {
            TRACE_DEVEL("Failed to encrypt data. reason = %d\n", reason);
            rc = icsf_to_ock_err(rc, reason);
        }
        goto done;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }

    if ((is_length_only && rc != CKR_OK) ||
        (!is_length_only && rc != CKR_BUFFER_TOO_SMALL))
        free_encr_ctx(encr_ctx);

    return rc;
}

/*
 * Initialize a decryption operation.
 */
CK_RV icsftok_decrypt_init(STDLL_TokData_t * tokdata,
                           SESSION * session, CK_MECHANISM_PTR mech,
                           CK_OBJECT_HANDLE key)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    ENCR_DECR_CONTEXT *decr_ctx = &session->decr_ctx;
    struct icsf_multi_part_context *multi_part_ctx = NULL;
    size_t block_size = 0;
    int symmetric = 0;
    struct icsf_object_mapping *mapping = NULL;

    /* Check session */
    if (!get_session_state(tokdata, session->handle)) {
        rc = CKR_SESSION_HANDLE_INVALID;
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        goto done;
    }

    /* Get algorithm type */
    if ((rc = get_crypt_type(mech, &symmetric)))
        goto done;

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, key))) {
        rc = CKR_KEY_HANDLE_INVALID;
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        goto done;
    }
    rc = tokdata->policy->is_mech_allowed(tokdata->policy, mech,
                                          &mapping->strength,
                                          POLICY_CHECK_DECRYPT,
                                          session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: decrypt init\n");
        goto done;
    }

    /** validate the mechanism parameter length here */
    if ((rc = validate_mech_parameters(mech)))
        goto done;

    /* Initialize decryption context */
    free_encr_ctx(decr_ctx);
    decr_ctx->key = key;
    decr_ctx->active = TRUE;
    decr_ctx->multi = FALSE;

    /* Copy mechanism */
    if (mech->pParameter == NULL || mech->ulParameterLen == 0) {
        decr_ctx->mech.ulParameterLen = 0;
        decr_ctx->mech.pParameter = NULL;
    } else {
        decr_ctx->mech.pParameter = malloc(mech->ulParameterLen);
        if (!decr_ctx->mech.pParameter) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rc = CKR_HOST_MEMORY;
            goto done;
        }
        decr_ctx->mech.ulParameterLen = mech->ulParameterLen;
        memcpy(decr_ctx->mech.pParameter, mech->pParameter,
               mech->ulParameterLen);
    }
    decr_ctx->mech.mechanism = mech->mechanism;

    /*
     * Asymmetric algorithms don't support multi-part and then there's no
     * need to allocate context.
     */
    if (!symmetric)
        goto done;

    /* Allocate context for multi-part operations */
    if (!(multi_part_ctx = malloc(sizeof(*multi_part_ctx)))) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    decr_ctx->context = (void *) multi_part_ctx;

    /* Chained data has always a fixed length */
    memset(multi_part_ctx, 0, sizeof(*multi_part_ctx));

    decr_ctx->context_free_func = icsf_multi_part_ctx_free;
    decr_ctx->state_unsaveable = TRUE;

    /* Check mechanism and get block size */
    rc = icsf_block_size(mech->mechanism, &block_size);
    if (rc != CKR_OK)
        goto done;

    /*
     * data is used to retain data until at least the block size is reached.
     */
    multi_part_ctx->data_len = block_size;
    multi_part_ctx->data = malloc(multi_part_ctx->data_len);
    if (!multi_part_ctx->data) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }

done:
    if (rc == CKR_OK && mapping != NULL &&
        tokdata->statistics->increment_func != NULL)
        tokdata->statistics->increment_func(tokdata->statistics,
                                            session->session_info.slotID,
                                            mech, mapping->strength.strength);

    if (rc != CKR_OK)
        free_encr_ctx(decr_ctx);
    bt_put_node_value(&icsf_data->objects, mapping);
    mapping = NULL;

    return rc;
}

/*
 * Decrypt data and finalize a decryption operation.
 */
CK_RV icsftok_decrypt(STDLL_TokData_t * tokdata,
                      SESSION * session, CK_BYTE_PTR input_data,
                      CK_ULONG input_data_len, CK_BYTE_PTR output_data,
                      CK_ULONG_PTR p_output_data_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    CK_BBOOL is_length_only = (output_data == NULL);
    ENCR_DECR_CONTEXT *decr_ctx = &session->decr_ctx;
    struct session_state *session_state;
    struct icsf_object_mapping *mapping = NULL;
    char chain_data[ICSF_CHAINING_DATA_LEN] = { 0, };
    size_t chain_data_len = sizeof(chain_data), output_data_len;
    int reason = 0;
    int symmetric = 0;

    /* Get algorithm type */
    if ((rc = get_crypt_type(&decr_ctx->mech, &symmetric)))
        goto done;

    /* Check if there's a multi-part decryption in progress */
    if (decr_ctx->multi) {
        TRACE_ERROR("%s\n", ock_err(ERR_OPERATION_ACTIVE));
        rc = CKR_OPERATION_ACTIVE;
        goto done;
    }

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, decr_ctx->key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }

    /* Decrypt data using remote token. */
    output_data_len = *p_output_data_len;
    if (symmetric) {
        rc = icsf_secret_key_decrypt(session_state->ld, &reason,
                                     &mapping->icsf_object,
                                     &decr_ctx->mech,
                                     ICSF_CHAINING_ONLY, (char *)input_data,
                                     input_data_len, (char *)output_data,
                                     &output_data_len, chain_data,
                                     &chain_data_len);
    } else {
        rc = icsf_private_key_sign(session_state->ld, &reason, TRUE,
                                   &mapping->icsf_object,
                                   &decr_ctx->mech, (char *)input_data,
                                   input_data_len, (char *)output_data,
                                   &output_data_len);
    }
    *p_output_data_len = output_data_len;
    if (rc) {
        if (reason == ICSF_REASON_OUTPUT_PARAMETER_TOO_SHORT) {
            if (is_length_only) {
                /*
                 * Parameter too short is not a problem when
                 * querying the expect output size.
                 */
                rc = CKR_OK;
            } else {
                TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
                rc = CKR_BUFFER_TOO_SMALL;
            }
        } else {
            TRACE_DEVEL("Failed to decrypt data. reason = %d\n", reason);
            rc = icsf_to_ock_err(rc, reason);
        }
        goto done;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }

    if (rc != CKR_BUFFER_TOO_SMALL && !(rc == CKR_OK && is_length_only))
        free_encr_ctx(decr_ctx);

    return rc;
}

/*
 * Multi-part decryption.
 */
CK_RV icsftok_decrypt_update(STDLL_TokData_t * tokdata,
                             SESSION * session, CK_BYTE_PTR input_part,
                             CK_ULONG input_part_len, CK_BYTE_PTR output_part,
                             CK_ULONG_PTR p_output_part_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    CK_BBOOL is_length_only = (output_part == NULL);
    ENCR_DECR_CONTEXT *decr_ctx = &session->decr_ctx;
    struct icsf_multi_part_context *multi_part_ctx;
    struct session_state *session_state;
    struct icsf_object_mapping *mapping = NULL;
    char chain_data[ICSF_CHAINING_DATA_LEN] = { 0, };
    size_t chain_data_len = sizeof(chain_data), output_part_len;
    CK_ULONG total, remaining;
    char *buffer = NULL;
    int chaining;
    int reason = 0;
    int padding = 0;
    int symmetric = 0;

    /* Multi-part is not supported for asymmetric algorithms. */
    if ((rc = get_crypt_type(&decr_ctx->mech, &symmetric)))
        goto done;
    if (!symmetric) {
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
        goto done;
    }

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, decr_ctx->key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }

    multi_part_ctx = (struct icsf_multi_part_context *) decr_ctx->context;

    /* Define the type of the call */
    switch (decr_ctx->mech.mechanism) {
    case CKM_AES_ECB:
    case CKM_DES_ECB:
    case CKM_DES3_ECB:
        /* ICSF just support the chaining mode ONLY for ECB. */
        chaining = ICSF_CHAINING_ONLY;
        break;
    case CKM_AES_CBC_PAD:
    case CKM_DES_CBC_PAD:
    case CKM_DES3_CBC_PAD:
        padding = 1;
        /* fallthrough */
    default:
        if (multi_part_ctx->initiated) {
            chaining = ICSF_CHAINING_CONTINUE;
            memcpy(chain_data, multi_part_ctx->chain_data, chain_data_len);
        } else {
            chaining = ICSF_CHAINING_INITIAL;
        }
    }

    /*
     * Data needs to be sent to ICSF in chucks with size that is multiple of
     * block size. Any remaining data is kept in the multi-part context and
     * can be sent in a further call of the update function or when the
     * finalize function is called.
     *
     * When padding is used, there's no way to know if the current block of
     * data is the one that contains the padding, So a block is kept in
     * multi-part context when the data available is exactly multiple of the
     * block size.
     */
    if (input_part_len > SIZE_MAX - multi_part_ctx->used_data_len) {
        TRACE_ERROR("Input length overflow.\n");
        rc = CKR_DATA_LEN_RANGE;
        goto done;
    }
    total = multi_part_ctx->used_data_len + input_part_len;
    if (!padding) {
        remaining = total % multi_part_ctx->data_len;
    } else {
        remaining = MIN(((total - 1) % multi_part_ctx->data_len) + 1, total);
    }

    /*
     * If there's no enough data to make a call, skip it.
     */
    if (total < multi_part_ctx->data_len ||
        (padding && total == multi_part_ctx->data_len)) {
        *p_output_part_len = 0;
        goto keep_remaining_data;
    }


    /*
     * The data to be decrypted should have length that is multiple of the
     * block size. It is composed by data kept in the multi-part context
     * concatenated with part of the data given.
     */
    if (!(buffer = malloc(total - remaining))) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    memcpy(buffer, multi_part_ctx->data, multi_part_ctx->used_data_len);
    if (input_part_len > remaining)
        memcpy(buffer + multi_part_ctx->used_data_len, input_part,
               input_part_len - remaining);

    /* Decrypt data using remote token. */
    output_part_len = *p_output_part_len;
    rc = icsf_secret_key_decrypt(session_state->ld, &reason,
                                 &mapping->icsf_object,
                                 &decr_ctx->mech, chaining,
                                 buffer, total - remaining,
                                 (char *)output_part, &output_part_len,
                                 chain_data, &chain_data_len);
    *p_output_part_len = output_part_len;
    if (rc) {
        if (reason == ICSF_REASON_OUTPUT_PARAMETER_TOO_SHORT) {
            if (is_length_only) {
                /*
                 * Parameter too short is not a problem when
                 * querying the expect output size.
                 */
                rc = CKR_OK;
            } else {
                TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
                rc = CKR_BUFFER_TOO_SMALL;
            }
        } else {
            TRACE_DEVEL("Failed to decrypt data. reason = %d\n", reason);
            rc = icsf_to_ock_err(rc, reason);
        }
        goto done;
    }

    /* If this is the first block sent for multi-part set the context_len */
    if (!multi_part_ctx->initiated)
        decr_ctx->context_len = sizeof(*multi_part_ctx);

    /*
     * When blocks are sent it's necessary to keep the chain data returned
     * to be used in a subsequent call.
     */
    if (!is_length_only) {
        /* Copy chain data into context */
        memcpy(multi_part_ctx->chain_data, chain_data, chain_data_len);

        /* Mark multi-part operation as initiated */
        multi_part_ctx->initiated = TRUE;

        /* Mark multi-part operation in decr_ctx in session */
        decr_ctx->multi = TRUE;

        /* Data stored in cache was used */
        multi_part_ctx->used_data_len = 0;
    }

keep_remaining_data:
    /* Keep the remaining data to a next call */
    if (!is_length_only) {
        /* Copy remaining part of input_part into context */
        if (total < multi_part_ctx->data_len ||
            (padding && total == multi_part_ctx->data_len)) {
            if (input_part_len > 0)
                memcpy(multi_part_ctx->data +
                       multi_part_ctx->used_data_len, input_part,
                       input_part_len);
        } else {
            memcpy(multi_part_ctx->data,
                   input_part + input_part_len - remaining, remaining);
        }
        multi_part_ctx->used_data_len = remaining;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }

    /* Free resources */
    if (buffer)
        free(buffer);

    if (rc != CKR_OK && rc != CKR_BUFFER_TOO_SMALL)
        free_encr_ctx(decr_ctx);

    return rc;
}

/*
 * Finalize a multi-part decryption.
 */
CK_RV icsftok_decrypt_final(STDLL_TokData_t * tokdata,
                            SESSION * session, CK_BYTE_PTR output_part,
                            CK_ULONG_PTR p_output_part_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    CK_BBOOL is_length_only = (output_part == NULL);
    ENCR_DECR_CONTEXT *decr_ctx = &session->decr_ctx;
    struct icsf_multi_part_context *multi_part_ctx;
    struct session_state *session_state;
    struct icsf_object_mapping *mapping = NULL;
    char chain_data[ICSF_CHAINING_DATA_LEN] = { 0, };
    size_t chain_data_len = sizeof(chain_data), output_part_len;
    int chaining;
    int reason = 0;
    int symmetric = 0;

    /* Multi-part is not supported for asymmetric algorithms. */
    if ((rc = get_crypt_type(&decr_ctx->mech, &symmetric)))
        goto done;
    if (!symmetric) {
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
        goto done;
    }

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, decr_ctx->key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }

    /* Define the type of the call */
    multi_part_ctx = (struct icsf_multi_part_context *) decr_ctx->context;
    switch (decr_ctx->mech.mechanism) {
    case CKM_AES_ECB:
    case CKM_DES_ECB:
    case CKM_DES3_ECB:
        /*
         * When not using a chained algorithm and there's no remaining
         * data, don't call ICSF.
         */
        *p_output_part_len = 0;
        if (!multi_part_ctx->used_data_len)
            goto done;

        /* ICSF just support the chaining mode ONLY for ECB. */
        chaining = ICSF_CHAINING_ONLY;
        break;
    default:
        if (multi_part_ctx->initiated) {
            chaining = ICSF_CHAINING_FINAL;
            memcpy(chain_data, multi_part_ctx->chain_data, chain_data_len);
        } else {
            chaining = ICSF_CHAINING_ONLY;
        }
    }

    /*
     * Decrypt data using remote token.
     *
     * All the data in multi-part context should be sent.
     */
    output_part_len = *p_output_part_len;
    rc = icsf_secret_key_decrypt(session_state->ld, &reason,
                                 &mapping->icsf_object,
                                 &decr_ctx->mech, chaining,
                                 multi_part_ctx->data,
                                 multi_part_ctx->used_data_len,
                                 (char *)output_part, &output_part_len,
                                 chain_data, &chain_data_len);
    *p_output_part_len = output_part_len;
    if (rc) {
        if (reason == ICSF_REASON_OUTPUT_PARAMETER_TOO_SHORT) {
            if (is_length_only) {
                /*
                 * Parameter too short is not a problem when
                 * querying the expect output size.
                 */
                rc = CKR_OK;
            } else {
                TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
                rc = CKR_BUFFER_TOO_SMALL;
            }
        } else {
            TRACE_DEVEL("Failed to decrypt data. reason = %d\n", reason);
            rc = icsf_to_ock_err(rc, reason);
        }
        goto done;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }

    if ((is_length_only && rc != CKR_OK) ||
        (!is_length_only && rc != CKR_BUFFER_TOO_SMALL))
        free_encr_ctx(decr_ctx);

    return rc;
}

/*
 * Get the attribute values for a list of attributes.
 */
CK_RV icsftok_get_attribute_value(STDLL_TokData_t * tokdata,
                                  SESSION * sess, CK_OBJECT_HANDLE handle,
                                  CK_ATTRIBUTE * pTemplate, CK_ULONG ulCount,
                                  CK_ULONG * obj_size)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    CK_BBOOL priv_obj;
    struct session_state *session_state;
    struct icsf_object_mapping *mapping = NULL;
    BerElement *cached_result = NULL;
    int reason = 0;

    CK_ATTRIBUTE priv_attr[] = {
        {CKA_PRIVATE, &priv_obj, sizeof(priv_obj)}
        ,
    };

    /* Get session state */
    if (!(session_state = get_session_state(tokdata, sess->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        return CKR_SESSION_HANDLE_INVALID;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        return CKR_USER_NOT_LOGGED_IN;
    }

    /* get the object handle */
    mapping = bt_get_node_value(&icsf_data->objects, handle);

    if (!mapping) {
        TRACE_ERROR("%s\n", ock_err(ERR_OBJECT_HANDLE_INVALID));
        rc = CKR_OBJECT_HANDLE_INVALID;
        goto done;
    }

    /* get the private attribute so we can check the permissions */
    rc = icsf_get_attribute(session_state->ld, &reason, &cached_result,
                            &mapping->icsf_object, priv_attr, 1);
    if (rc != CKR_OK) {
        TRACE_DEVEL("icsf_get_attribute failed\n");
        rc = icsf_to_ock_err(rc, reason);
        goto done;
    }

    if (priv_obj == TRUE) {
        if (sess->session_info.state == CKS_RO_PUBLIC_SESSION ||
            sess->session_info.state == CKS_RW_PUBLIC_SESSION ||
            sess->session_info.state == CKS_RW_SO_FUNCTIONS) {
            TRACE_ERROR("%s\n", ock_err(ERR_USER_NOT_LOGGED_IN));
            rc = CKR_USER_NOT_LOGGED_IN;
            goto done;
        }
    }
    // get requested attributes and values if the obj_size ptr is not set
    if (!obj_size) {
        /* Now call icsf to get the attribute values */
        rc = icsf_get_attribute(session_state->ld, &reason, &cached_result,
                                &mapping->icsf_object, pTemplate, ulCount);

        if (rc != CKR_OK) {
            TRACE_DEVEL("icsf_get_attribute failed\n");
            rc = icsf_to_ock_err(rc, reason);
        }
    } else {
        /* if size is specified get the object size from remote end */
        rc = icsf_get_object_size(session_state->ld, &reason,
                                  &mapping->icsf_object, ulCount, obj_size);

        if (rc != CKR_OK) {
            TRACE_DEVEL("icsf_get_object_size failed\n");
            rc = icsf_to_ock_err(rc, reason);
        }
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }

    if (cached_result != NULL)
        ber_free(cached_result, 1);

    return rc;
}

/*
 * Set attribute values for a list of attributes.
 */
CK_RV icsftok_set_attribute_value(STDLL_TokData_t * tokdata,
                                  SESSION * sess, CK_OBJECT_HANDLE handle,
                                  CK_ATTRIBUTE * pTemplate, CK_ULONG ulCount)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    struct session_state *session_state;
    struct icsf_object_mapping *mapping = NULL;
    CK_BBOOL is_priv;
    CK_BBOOL is_token;
    CK_RV rc = CKR_OK;
    int reason = 0;

    CK_ATTRIBUTE priv_attrs[] = {
        {CKA_PRIVATE, &is_priv, sizeof(is_priv)}
        ,
        {CKA_TOKEN, &is_token, sizeof(is_token)}
        ,
    };

    rc = check_attribute_array_duplicates(pTemplate, ulCount);
    if (rc != CKR_OK)
        return rc;

    /* Get session state */
    if (!(session_state = get_session_state(tokdata, sess->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        return CKR_SESSION_HANDLE_INVALID;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        return CKR_USER_NOT_LOGGED_IN;
    }

    /* get the object handle */
    mapping = bt_get_node_value(&icsf_data->objects, handle);

    if (!mapping) {
        TRACE_ERROR("%s\n", ock_err(ERR_OBJECT_HANDLE_INVALID));
        rc = CKR_OBJECT_HANDLE_INVALID;
        goto done;
    }

    /* check permissions :
     * first get CKA_PRIVATE since we need to check againse session
     * icsf will check if the attributes are modifiable
     */
    rc = icsf_get_attribute(session_state->ld, &reason, NULL,
                            &mapping->icsf_object, priv_attrs, 2);
    if (rc != CKR_OK) {
        TRACE_DEVEL("icsf_get_attribute failed\n");
        rc = icsf_to_ock_err(rc, reason);
        goto done;
    }

    /* Check permissions based on attributes and session */
    rc = check_session_permissions(sess, priv_attrs, 2);
    if (rc != CKR_OK) {
        TRACE_DEVEL("check_session_permissions failed\n");
        goto done;
    }

    /* Now call into icsf to set the attribute values */
    rc = icsf_set_attribute(session_state->ld, &reason,
                            &mapping->icsf_object, pTemplate, ulCount);
    if (rc != CKR_OK) {
        TRACE_ERROR("icsf_set_attribute failed\n");
        rc = icsf_to_ock_err(rc, reason);
        goto done;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }

    return rc;
}

/*
 * Initialize a search for token and session objects that match a template.
 */
CK_RV icsftok_find_objects_init(STDLL_TokData_t * tokdata, SESSION * sess,
                                CK_ATTRIBUTE * pTemplate, CK_ULONG ulCount)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    char token_name[sizeof(tokdata->nv_token_data->token_info.label) + 1];
    struct session_state *session_state;
    struct icsf_object_record records[MAX_RECORDS];
    struct icsf_object_record *previous = NULL;
    size_t records_len;
    unsigned int i, j;
    int node_number, rc;
    int reason = 0;
    CK_RV rv = CKR_OK;
    struct icsf_policy_attr pattr = { 0 };
    CK_ATTRIBUTE *effective_template = NULL;
    CK_ULONG effective_count = 0;
    CK_BBOOL priv_false = FALSE;
    CK_BBOOL tmpl_priv = FALSE;
    CK_BBOOL tmpl_has_priv = FALSE;

    /* Initialize the found object list. In keeping with other tokens,
     * if the list does not exist, allocate list big enough for MAX_RECORD
     * handles. reallocate later if more needed.
     */
    if (sess->find_list == NULL) {
        sess->find_list =
            (CK_OBJECT_HANDLE *) malloc(10 * sizeof(CK_OBJECT_HANDLE));
        if (!sess->find_list) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            return CKR_HOST_MEMORY;
        }
        sess->find_len = 10;
    }
    memset(sess->find_list, 0x0, sess->find_len * sizeof(CK_OBJECT_HANDLE));
    sess->find_count = 0;
    sess->find_idx = 0;

    /* Prepare to query ICSF for list objects
     * Copy token name from shared memory
     */
    rc = XProcLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get process lock.\n");
        return rc;
    }

    strunpad(token_name, (const char *)tokdata->nv_token_data->token_info.label,
             sizeof(tokdata->nv_token_data->token_info.label), ' ');

    rc = XProcUnLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to release process lock.\n");
        return rc;
    }

    /* Get session state */
    if (!(session_state = get_session_state(tokdata, sess->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        return CKR_SESSION_HANDLE_INVALID;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        return CKR_USER_NOT_LOGGED_IN;
    }

    /*
     * Build the effective template to pass to ICSF.
     *
     * Public and SO sessions may only see public objects (CKA_PRIVATE=FALSE).
     * If the session state is CKS_RW_SO_FUNCTIONS or a public session state,
     * enforce CKA_PRIVATE=FALSE in the search template:
     *   - If the caller's template already requests CKA_PRIVATE=TRUE, no
     *     objects can be visible to this session — return an empty result.
     *   - Otherwise append CKA_PRIVATE=FALSE to the template so that ICSF
     *     performs the filtering server-side.
     *
     * User sessions (RO or RW) see all objects that ICSF returns; no extra
     * filtering is needed because the LDAP credential already limits access.
     */
    if (sess->session_info.state == CKS_RO_PUBLIC_SESSION ||
        sess->session_info.state == CKS_RW_PUBLIC_SESSION ||
        sess->session_info.state == CKS_RW_SO_FUNCTIONS) {

        for (i = 0; i < ulCount; i++) {
            if (pTemplate[i].type == CKA_PRIVATE &&
                pTemplate[i].pValue != NULL &&
                pTemplate[i].ulValueLen == sizeof(CK_BBOOL)) {
                tmpl_has_priv = TRUE;
                tmpl_priv = *(CK_BBOOL *) pTemplate[i].pValue;
            }
        }
        if (tmpl_has_priv && tmpl_priv == TRUE) {
            /* Caller asks for private objects but session cannot see them. */
            sess->find_active = TRUE;
            goto done;
        }

        if (tmpl_has_priv) {
            /* CKA_PRIVATE=FALSE is already in the template; use as-is. */
            effective_template = pTemplate;
            effective_count = ulCount;
        } else {
            /* Build augmented template with CKA_PRIVATE=FALSE appended. */
            effective_count = ulCount + 1;
            effective_template = malloc(effective_count * sizeof(CK_ATTRIBUTE));
            if (!effective_template) {
                TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
                rv = CKR_HOST_MEMORY;
                goto done;
            }
            if (ulCount > 0)
                memcpy(effective_template, pTemplate,
                       ulCount * sizeof(CK_ATTRIBUTE));
            effective_template[ulCount].type = CKA_PRIVATE;
            effective_template[ulCount].pValue = &priv_false;
            effective_template[ulCount].ulValueLen = sizeof(priv_false);
        }
    } else {
        effective_template = pTemplate;
        effective_count = ulCount;
    }

    /* clear out records */
    memset(records, 0, MAX_RECORDS * (sizeof(struct icsf_object_record)));

    do {
        records_len = sizeof(records) / sizeof(struct icsf_object_record);
        rc = icsf_list_objects(session_state->ld, &reason, token_name,
                               effective_count, effective_template, previous,
                               records, &records_len, 0);
        if (ICSF_RC_IS_ERROR(rc)) {
            TRACE_DEVEL("Failed to list objects.\n");
            rv = icsf_to_ock_err(rc, reason);
            goto done;
        }

        /* Now step thru the object btree so we can find the node
         * value for any matching objects we retrieved from ICSF.
         * If we cannot find a matching object in the btree,
         * then add it so we can get a node value.
         * And also because ICSF object database is authoritative.
         */

        for (i = 0; i < records_len; i++) {

            /* mark not found */
            node_number = 0;

            for (j = 1; j <= icsf_data->objects.size; j++) {
                struct icsf_object_mapping *mapping = NULL;

                /* skip missing ids */
                mapping = bt_get_node_value(&icsf_data->objects, j);
                if (mapping) {
                    if (memcmp(&records[i],
                               &mapping->icsf_object,
                               sizeof(struct icsf_object_record)) == 0) {
                        node_number = j;
                        bt_put_node_value(&icsf_data->objects, mapping);
                        mapping = NULL;
                        break;
                    }
                    bt_put_node_value(&icsf_data->objects, mapping);
                    mapping = NULL;
                } else {
                    continue;
                }
            }
            /* if could not find in our object tree, then add it
             * since ICSF object database is authoritative.
             */
            if (!node_number) {
                struct icsf_object_mapping *new_mapping;

                if (!(new_mapping = malloc(sizeof(*new_mapping)))) {
                    TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
                    rv = CKR_HOST_MEMORY;
                    goto done;
                }
                new_mapping->session_id = sess->handle;
                new_mapping->icsf_object = records[i];
                /* Policy check */
                pattr.ld = session_state->ld;
                pattr.icsf_object = &new_mapping->icsf_object;
                /* Ignore policy violations here since the point is to get
                 * the correct strength classification for the usage scenario
                 * which will then allow or block key usage. */
                tokdata->policy->store_object_strength(
                     tokdata->policy, &new_mapping->strength,
                     icsf_policy_get_attr, &pattr, icsf_policy_free_attr, sess);

                if (!(node_number = bt_node_add(&icsf_data->objects,
                                                new_mapping))) {
                    TRACE_ERROR("Failed to add object to " "binary tree.\n");
                    rv = CKR_FUNCTION_FAILED;
                    free(new_mapping);
                    goto done;
                }
            }

            /* Add to our findobject list */
            if (node_number) {
                sess->find_list[sess->find_count] = node_number;
                sess->find_count++;

                if (sess->find_count >= sess->find_len) {
                    void *find_list;
                    size_t find_len;

                    if (sess->find_len > SIZE_MAX - MAX_RECORDS) {
                        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
                        rv = CKR_HOST_MEMORY;
                        goto done;
                    }

                    find_len = sess->find_len + MAX_RECORDS;
                    find_list = realloc(sess->find_list,
                                        find_len * sizeof(CK_OBJECT_HANDLE));
                    if (!find_list) {
                        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
                        rv = CKR_HOST_MEMORY;
                        goto done;
                    }
                    sess->find_list = find_list;
                    sess->find_len = find_len;
                }
            }
        }

        if (records_len)
            previous = &records[records_len - 1];
    } while (records_len);

    sess->find_active = TRUE;

done:
    if (effective_template != pTemplate)
        free(effective_template);
    return rv;
}

/*
 * Destroy an object.
 */
CK_RV icsftok_destroy_object(STDLL_TokData_t * tokdata, SESSION * sess,
                             CK_OBJECT_HANDLE handle)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    struct session_state *session_state;
    struct icsf_object_mapping *mapping = NULL;
    int reason;
    CK_RV rc = CKR_OK;
    CK_BBOOL is_priv;
    CK_ATTRIBUTE priv_attr[] = {
        {CKA_PRIVATE, &is_priv, sizeof(is_priv)},
    };

    /* Get session state */
    if (!(session_state = get_session_state(tokdata, sess->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        return CKR_SESSION_HANDLE_INVALID;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        return CKR_USER_NOT_LOGGED_IN;
    }

    /* get the object handle */
    mapping = bt_get_node_value(&icsf_data->objects, handle);

    if (!mapping) {
        TRACE_ERROR("%s\n", ock_err(ERR_OBJECT_HANDLE_INVALID));
        rc = CKR_OBJECT_HANDLE_INVALID;
        goto done;
    }

    /* Public and SO sessions may not access private objects. */
    if (sess->session_info.state == CKS_RO_PUBLIC_SESSION ||
        sess->session_info.state == CKS_RW_PUBLIC_SESSION ||
        sess->session_info.state == CKS_RW_SO_FUNCTIONS) {
        rc = icsf_get_attribute(session_state->ld, &reason, NULL,
                                &mapping->icsf_object, priv_attr, 1);
        if (rc != CKR_OK) {
            TRACE_DEVEL("icsf_get_attribute failed\n");
            rc = icsf_to_ock_err(rc, reason);
            goto done;
        }
        if (is_priv == TRUE) {
            TRACE_ERROR("%s\n", ock_err(ERR_USER_NOT_LOGGED_IN));
            rc = CKR_USER_NOT_LOGGED_IN;
            goto done;
        }
    }

    /* Now remove the object from ICSF */
    rc = icsf_destroy_object(session_state->ld, &reason, &mapping->icsf_object);
    if (rc != 0) {
        TRACE_DEVEL("icsf_destroy_object failed\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    bt_put_node_value(&icsf_data->objects, mapping);
    mapping = NULL;

    /* Now remove the object from the object btree */
    bt_node_free(&icsf_data->objects, handle, TRUE);

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }
    return rc;
}

/*
 * Free all data pointed by SIGN_VERIFY_CONTEXT and set everything to zero.
 */
static void free_sv_ctx(SIGN_VERIFY_CONTEXT * ctx)
{
    struct icsf_multi_part_context *multi_part_ctx;

    if (!ctx)
        return;

    /* Initialize encryption context */
    multi_part_ctx = (struct icsf_multi_part_context *) ctx->context;
    if (multi_part_ctx) {
        if (multi_part_ctx->data) {
            OPENSSL_cleanse(multi_part_ctx->data, multi_part_ctx->data_len);
            free(multi_part_ctx->data);
        }
        OPENSSL_cleanse(multi_part_ctx, sizeof(*multi_part_ctx));
        free(multi_part_ctx);
    }
    if (ctx->mech.pParameter)
        free(ctx->mech.pParameter);

    ctx->context = NULL;
    ctx->context_len = 0;
    ctx->context_free_func = NULL;
    memset(&ctx->mech, 0, sizeof(ctx->mech));
}

/*
 * get the hash size for hmacs.
 */
int get_signverify_len(CK_MECHANISM mech)
{
    switch (mech.mechanism) {
    case CKM_MD5_HMAC:
    case CKM_SSL3_MD5_MAC:
        return MD5_HASH_SIZE;
    case CKM_SHA_1_HMAC:
    case CKM_SSL3_SHA1_MAC:
        return SHA1_HASH_SIZE;
    case CKM_SHA224_HMAC:
        return SHA224_HASH_SIZE;
    case CKM_SHA256_HMAC:
        return SHA256_HASH_SIZE;
    case CKM_SHA384_HMAC:
        return SHA384_HASH_SIZE;
    case CKM_SHA512_HMAC:
        return SHA512_HASH_SIZE;
    case CKM_SHA3_224_HMAC:
        return SHA3_224_HASH_SIZE;
    case CKM_SHA3_256_HMAC:
        return SHA3_256_HASH_SIZE;
    case CKM_SHA3_384_HMAC:
        return SHA3_384_HASH_SIZE;
    case CKM_SHA3_512_HMAC:
        return SHA3_512_HASH_SIZE;
    }

    return -1;
}

CK_RV icsftok_sign_init(STDLL_TokData_t * tokdata,
                        SESSION * session, CK_MECHANISM * mech,
                        CK_OBJECT_HANDLE key)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    struct session_state *session_state;
    SIGN_VERIFY_CONTEXT *ctx = &session->sign_ctx;
    struct icsf_multi_part_context *multi_part_ctx = NULL;
    struct icsf_object_mapping *mapping = NULL;
    CK_RV rc = CKR_OK;
    CK_BBOOL multi = FALSE;
    CK_BBOOL datacaching = FALSE;
    CK_MAC_GENERAL_PARAMS *param;

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        return CKR_SESSION_HANDLE_INVALID;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        return rc;
    }
    rc = tokdata->policy->is_mech_allowed(tokdata->policy, mech,
                                          &mapping->strength,
                                          POLICY_CHECK_SIGNATURE,
                                          session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: Sign init\n");
        goto done;
    }

    /* Check the mechanism info */
    switch (mech->mechanism) {
    case CKM_RSA_X_509:
    case CKM_RSA_PKCS:
    case CKM_DSA:
    case CKM_ECDSA:
        /* these do not do multipart and do not require
         * a mechanism parameter.
         */
        if (mech->ulParameterLen != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }
        multi = FALSE;
        break;
    case CKM_MD5_HMAC:
    case CKM_SHA_1_HMAC:
    case CKM_SHA224_HMAC:
    case CKM_SHA256_HMAC:
    case CKM_SHA384_HMAC:
    case CKM_SHA512_HMAC:
    case CKM_SHA3_224_HMAC:
    case CKM_SHA3_256_HMAC:
    case CKM_SHA3_384_HMAC:
    case CKM_SHA3_512_HMAC:
        /* hmacs can do mulitpart and do not require a
         *  mechanism parameter.
         */
        if (mech->ulParameterLen != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }
        multi = TRUE;
        break;
    case CKM_SSL3_MD5_MAC:
    case CKM_SSL3_SHA1_MAC:
        /* can do mulitpart and take a mech parameter */

        param = (CK_MAC_GENERAL_PARAMS *) mech->pParameter;

        if (mech->ulParameterLen != sizeof(CK_MAC_GENERAL_PARAMS) ||
            mech->pParameter == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }
        if (((mech->mechanism == CKM_SSL3_MD5_MAC) && (*param != 16)) ||
            ((mech->mechanism == CKM_SSL3_SHA1_MAC) && (*param != 20))) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }

        multi = TRUE;
        break;
    case CKM_MD5_RSA_PKCS:
    case CKM_SHA1_RSA_PKCS:
    case CKM_SHA224_RSA_PKCS:
    case CKM_SHA256_RSA_PKCS:
    case CKM_SHA384_RSA_PKCS:
    case CKM_SHA512_RSA_PKCS:
    case CKM_DSA_SHA1:
    case CKM_ECDSA_SHA1:
    case CKM_ECDSA_SHA224:
    case CKM_ECDSA_SHA256:
    case CKM_ECDSA_SHA384:
    case CKM_ECDSA_SHA512:
        /* these can do mulitpart and require data caching
         * and do not require a mechanism parameter.
         */
        if (mech->ulParameterLen != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            return CKR_MECHANISM_PARAM_INVALID;
        }
        multi = TRUE;
        datacaching = TRUE;
        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        return CKR_MECHANISM_INVALID;
    }

    /* Initialize sign context */
    free_sv_ctx(ctx);

    /* Copy mechanism */
    if (mech->pParameter == NULL || mech->ulParameterLen == 0) {
        ctx->mech.ulParameterLen = 0;
        ctx->mech.pParameter = NULL;
    } else {
        ctx->mech.pParameter = malloc(mech->ulParameterLen);
        if (!ctx->mech.pParameter) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rc = CKR_HOST_MEMORY;
            goto done;
        }
        ctx->mech.ulParameterLen = mech->ulParameterLen;
        memcpy(ctx->mech.pParameter, mech->pParameter, mech->ulParameterLen);
    }
    ctx->mech.mechanism = mech->mechanism;

    /* If the mechanism supports multipart, prepare ctx */
    if (multi) {
        /* Allocate context for multi-part operations */
        if (!(multi_part_ctx = malloc(sizeof(*multi_part_ctx)))) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rc = CKR_HOST_MEMORY;
            goto done;
        }
        ctx->context_len = sizeof(*multi_part_ctx);
        ctx->context = (void *) multi_part_ctx;
        memset(multi_part_ctx, 0, sizeof(*multi_part_ctx));

        /* keep a cache to ensure multiple of blocksize
         * is sent to ICSF.
         */

        ctx->context_free_func = icsf_multi_part_ctx_free;
        ctx->state_unsaveable = TRUE;

        if (datacaching) {
            size_t blocksize;

            rc = icsf_block_size(mech->mechanism, &blocksize);
            if (rc != CKR_OK)
                goto done;
            multi_part_ctx->data_len = blocksize;
            multi_part_ctx->data = malloc(multi_part_ctx->data_len);
            if (!multi_part_ctx->data) {
                TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
                rc = CKR_HOST_MEMORY;
                goto done;
            }
            memset(multi_part_ctx->data, 0, blocksize);
        }
    } else {
        ctx->context_len = 0;
        ctx->context = NULL;
    }

    ctx->key = key;
    ctx->multi = FALSE;
    ctx->active = TRUE;

done:
    if (rc == CKR_OK && tokdata->statistics->increment_func != NULL)
        tokdata->statistics->increment_func(tokdata->statistics,
                                            session->session_info.slotID,
                                            mech, mapping->strength.strength);

    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }
    if (rc != CKR_OK)
        free_sv_ctx(ctx);

    return rc;
}

CK_RV icsftok_sign(STDLL_TokData_t * tokdata,
                   SESSION * session, CK_BYTE * in_data, CK_ULONG in_data_len,
                   CK_BYTE * signature, CK_ULONG * sig_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    struct session_state *session_state;
    SIGN_VERIFY_CONTEXT *ctx = &session->sign_ctx;
    struct icsf_object_mapping *mapping = NULL;
    char chain_data[ICSF_CHAINING_DATA_LEN] = { 0, };
    size_t chain_data_len = sizeof(chain_data), slen;
    CK_RV rc = CKR_OK;
    int hlen, reason;
    CK_BBOOL length_only = (signature == NULL);

    if (ctx->multi == TRUE) {
        TRACE_ERROR("%s\n", ock_err(ERR_OPERATION_ACTIVE));
        rc = CKR_OPERATION_ACTIVE;
        goto done;
    }

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, ctx->key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }

    switch (ctx->mech.mechanism) {
    case CKM_MD5_HMAC:
    case CKM_SHA_1_HMAC:
    case CKM_SHA224_HMAC:
    case CKM_SHA256_HMAC:
    case CKM_SHA384_HMAC:
    case CKM_SHA512_HMAC:
    case CKM_SHA3_224_HMAC:
    case CKM_SHA3_256_HMAC:
    case CKM_SHA3_384_HMAC:
    case CKM_SHA3_512_HMAC:
    case CKM_SSL3_MD5_MAC:
    case CKM_SSL3_SHA1_MAC:
        hlen = get_signverify_len(ctx->mech);
        if (hlen < 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
            rc = CKR_MECHANISM_INVALID;
            goto done;
        }

        if (length_only) {
            *sig_len = hlen;
            rc = CKR_OK;
            goto done;
        }

        if (*sig_len < (CK_ULONG)hlen) {
            *sig_len = hlen;
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            rc = CKR_BUFFER_TOO_SMALL;
            goto done;
        }

        slen = *sig_len;
        rc = icsf_hmac_sign(session_state->ld, &reason,
                            &mapping->icsf_object, &ctx->mech, "ONLY",
                            (char *)in_data, in_data_len,
                            (char *)signature, &slen,
                            chain_data, &chain_data_len);
        *sig_len = slen;
        if (rc != 0)
            rc = icsf_to_ock_err(rc, reason);
        break;
    case CKM_RSA_X_509:
    case CKM_RSA_PKCS:
    case CKM_DSA:
    case CKM_ECDSA:
        slen = *sig_len;
        rc = icsf_private_key_sign(session_state->ld, &reason, FALSE,
                                   &mapping->icsf_object, &ctx->mech,
                                   (char *)in_data, in_data_len,
                                   (char *)signature, &slen);
        *sig_len = slen;
        if (rc != 0) {
            if (reason == ICSF_REASON_OUTPUT_PARAMETER_TOO_SHORT &&
                length_only) {
                rc = CKR_OK;
            } else {
                TRACE_DEVEL("icsf_private_key_sign failed\n");
                rc = icsf_to_ock_err(rc, reason);
            }
        }
        break;
    case CKM_MD5_RSA_PKCS:
    case CKM_SHA1_RSA_PKCS:
    case CKM_SHA224_RSA_PKCS:
    case CKM_SHA256_RSA_PKCS:
    case CKM_SHA384_RSA_PKCS:
    case CKM_SHA512_RSA_PKCS:
    case CKM_DSA_SHA1:
    case CKM_ECDSA_SHA1:
    case CKM_ECDSA_SHA224:
    case CKM_ECDSA_SHA256:
    case CKM_ECDSA_SHA384:
    case CKM_ECDSA_SHA512:
        rc = icsf_hash_signverify(session_state->ld, &reason,
                                  &mapping->icsf_object, &ctx->mech,
                                  "ONLY", (char *)in_data, in_data_len,
                                  (char *)signature, sig_len,
                                  chain_data, &chain_data_len, 0);
        if (rc != 0) {
            if (reason == ICSF_REASON_OUTPUT_PARAMETER_TOO_SHORT &&
                length_only) {
                rc = CKR_OK;
            } else {
                TRACE_DEVEL("icsf_hash_signverify failed\n");
                rc = icsf_to_ock_err(rc, reason);
            }
        }
        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }
    if (rc != CKR_BUFFER_TOO_SMALL && !(rc == CKR_OK && length_only))
        free_sv_ctx(ctx);

    return rc;
}

CK_RV icsftok_sign_update(STDLL_TokData_t * tokdata,
                          SESSION * session, CK_BYTE * in_data,
                          CK_ULONG in_data_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    struct session_state *session_state;
    SIGN_VERIFY_CONTEXT *ctx = &session->sign_ctx;
    struct icsf_object_mapping *mapping = NULL;
    struct icsf_multi_part_context *multi_part_ctx = NULL;
    char chain_data[ICSF_CHAINING_DATA_LEN] = { 0, };
    size_t chain_data_len = sizeof(chain_data);
    CK_RV rc = CKR_OK;
    int reason;
    size_t siglen = 0;
    CK_ULONG total, remain, out_len = 0;
    char *buffer = NULL;

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, ctx->key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }

    /* indicate this is multipart operation and get chain info from ctx.
     * if any mechanisms that cannot do multipart sign come here, they
     * will not have had ctx->context allocated and will
     * get an error in switch below.
     */
    ctx->multi = TRUE;
    if (ctx->context) {
        multi_part_ctx = (struct icsf_multi_part_context *) ctx->context;
        if (multi_part_ctx->initiated)
            memcpy(chain_data, multi_part_ctx->chain_data, chain_data_len);
    } else {
        TRACE_ERROR("%s\n", ock_err(ERR_ARGUMENTS_BAD));
        rc = CKR_ARGUMENTS_BAD;
        goto done;
    }

    switch (ctx->mech.mechanism) {
    case CKM_MD5_HMAC:
    case CKM_SHA_1_HMAC:
    case CKM_SHA224_HMAC:
    case CKM_SHA256_HMAC:
    case CKM_SHA384_HMAC:
    case CKM_SHA512_HMAC:
    case CKM_SHA3_224_HMAC:
    case CKM_SHA3_256_HMAC:
    case CKM_SHA3_384_HMAC:
    case CKM_SHA3_512_HMAC:
    case CKM_SSL3_MD5_MAC:
    case CKM_SSL3_SHA1_MAC:
        rc = icsf_hmac_sign(session_state->ld, &reason,
                            &mapping->icsf_object, &ctx->mech,
                            (multi_part_ctx->initiated) ? "MIDDLE" : "FIRST",
                            (char *)in_data, in_data_len, NULL, &siglen,
                            chain_data, &chain_data_len);

        if (rc != 0) {
            TRACE_DEVEL("icsf_hmac_sign failed\n");
            rc = icsf_to_ock_err(rc, reason);
        } else {
            multi_part_ctx->initiated = TRUE;
            memcpy(multi_part_ctx->chain_data, chain_data, chain_data_len);
        }
        break;
    case CKM_MD5_RSA_PKCS:
    case CKM_SHA1_RSA_PKCS:
    case CKM_SHA224_RSA_PKCS:
    case CKM_SHA256_RSA_PKCS:
    case CKM_SHA384_RSA_PKCS:
    case CKM_SHA512_RSA_PKCS:
    case CKM_DSA_SHA1:
    case CKM_ECDSA_SHA1:
    case CKM_ECDSA_SHA224:
    case CKM_ECDSA_SHA256:
    case CKM_ECDSA_SHA384:
    case CKM_ECDSA_SHA512:
        /* caching data since ICSF wants in multiple of blocksize */
        if (multi_part_ctx && multi_part_ctx->data) {

            if (in_data_len > SIZE_MAX - multi_part_ctx->used_data_len) {
                TRACE_ERROR("Input length overflow.\n");
                rc = CKR_DATA_LEN_RANGE;
                goto done;
            }
            total = multi_part_ctx->used_data_len + in_data_len;
            remain = total % multi_part_ctx->data_len;

            /* if not enough to meet blocksize, cache and exit. */
            if (total < multi_part_ctx->data_len) {
                if (in_data_len > 0)
                    memcpy(multi_part_ctx->data + multi_part_ctx->used_data_len,
                           (char *)in_data, in_data_len);
                multi_part_ctx->used_data_len += in_data_len;

                rc = CKR_OK;
                goto done;
            } else {
                /* there is at least 1 block */

                out_len = total - remain;

                /* prepare a buffer to send data in */
                if (!(buffer = malloc(out_len))) {
                    TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
                    rc = CKR_HOST_MEMORY;
                    goto done;
                }
                memcpy(buffer, multi_part_ctx->data,
                       multi_part_ctx->used_data_len);
                if (out_len > multi_part_ctx->used_data_len)
                    memcpy(buffer + multi_part_ctx->used_data_len,
                           (char *)in_data,
                           out_len - multi_part_ctx->used_data_len);

                /* copy remainder of data to ctx
                 * for next time. caching.
                 */
                if (remain != 0)
                    memcpy(multi_part_ctx->data,
                           in_data + (in_data_len - remain), remain);

                multi_part_ctx->used_data_len = remain;
            }
        }

        rc = icsf_hash_signverify(session_state->ld, &reason,
                                  &mapping->icsf_object, &ctx->mech,
                                  (multi_part_ctx->
                                   initiated) ? "MIDDLE" : "FIRST", buffer,
                                  out_len, NULL, NULL, chain_data,
                                  &chain_data_len, 0);

        if (rc != 0) {
            TRACE_DEVEL("icsf_hash_signverify failed\n");
            rc = icsf_to_ock_err(rc, reason);
        } else {
            multi_part_ctx->initiated = TRUE;
            memcpy(multi_part_ctx->chain_data, chain_data, chain_data_len);
        }

        if (buffer)
            free(buffer);

        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }
    if (rc != CKR_OK)
        free_sv_ctx(ctx);

    return rc;
}

CK_RV icsftok_sign_final(STDLL_TokData_t * tokdata,
                         SESSION * session, CK_BYTE * signature,
                         CK_ULONG * sig_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    struct session_state *session_state;
    SIGN_VERIFY_CONTEXT *ctx = &session->sign_ctx;
    struct icsf_object_mapping *mapping = NULL;
    struct icsf_multi_part_context *multi_part_ctx = NULL;
    char chain_data[ICSF_CHAINING_DATA_LEN] = { 0, };
    size_t chain_data_len = sizeof(chain_data), slen;
    char *buffer = NULL;
    CK_RV rc = CKR_OK;
    int hlen, reason;
    CK_BBOOL length_only = (signature == NULL);

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, ctx->key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }

    /* get the chain data from ctx */
    if (ctx->context) {
        multi_part_ctx = (struct icsf_multi_part_context *) ctx->context;
        memcpy(chain_data, multi_part_ctx->chain_data, chain_data_len);
    } else {
        TRACE_ERROR("%s\n", ock_err(ERR_ARGUMENTS_BAD));
        rc = CKR_ARGUMENTS_BAD;
        goto done;
    }

    switch (ctx->mech.mechanism) {
    case CKM_MD5_HMAC:
    case CKM_SHA_1_HMAC:
    case CKM_SHA224_HMAC:
    case CKM_SHA256_HMAC:
    case CKM_SHA384_HMAC:
    case CKM_SHA512_HMAC:
    case CKM_SHA3_224_HMAC:
    case CKM_SHA3_256_HMAC:
    case CKM_SHA3_384_HMAC:
    case CKM_SHA3_512_HMAC:
    case CKM_SSL3_MD5_MAC:
    case CKM_SSL3_SHA1_MAC:
        hlen = get_signverify_len(ctx->mech);
        if (hlen < 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
            rc = CKR_MECHANISM_INVALID;
            goto done;
        }

        if (length_only) {
            *sig_len = hlen;
            rc = CKR_OK;
            goto done;
        }

        if (*sig_len < (CK_ULONG)hlen) {
            *sig_len = hlen;
            TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
            rc = CKR_BUFFER_TOO_SMALL;
            goto done;
        }

        slen = *sig_len;
        rc = icsf_hmac_sign(session_state->ld, &reason,
                            &mapping->icsf_object, &ctx->mech,
                            multi_part_ctx->initiated ? "LAST" : "ONLY", "",
                            0, (char *)signature, &slen,
                            chain_data, &chain_data_len);
        *sig_len = slen;
        if (rc != 0)
            rc = icsf_to_ock_err(rc, reason);
        break;
    case CKM_MD5_RSA_PKCS:
    case CKM_SHA1_RSA_PKCS:
    case CKM_SHA224_RSA_PKCS:
    case CKM_SHA256_RSA_PKCS:
    case CKM_SHA384_RSA_PKCS:
    case CKM_SHA512_RSA_PKCS:
    case CKM_DSA_SHA1:
    case CKM_ECDSA_SHA1:
    case CKM_ECDSA_SHA224:
    case CKM_ECDSA_SHA256:
    case CKM_ECDSA_SHA384:
    case CKM_ECDSA_SHA512:
        /* see if any data left in the cache */
        if (multi_part_ctx && multi_part_ctx->used_data_len) {
            if (!(buffer = malloc(multi_part_ctx->used_data_len))) {
                TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
                rc = CKR_HOST_MEMORY;
                goto done;
            }
            memcpy(buffer, multi_part_ctx->data, multi_part_ctx->used_data_len);
        }

        rc = icsf_hash_signverify(session_state->ld, &reason,
                                  &mapping->icsf_object, &ctx->mech,
                                  multi_part_ctx->initiated ? "LAST" : "ONLY",
                                  (buffer) ? buffer : NULL,
                                  multi_part_ctx->used_data_len,
                                  (char *)signature, sig_len,
                                  chain_data, &chain_data_len, 0);

        if (rc != 0) {
            if (reason == ICSF_REASON_OUTPUT_PARAMETER_TOO_SHORT &&
                length_only) {
                rc = CKR_OK;
            } else {
                TRACE_DEVEL("icsf_hash_signverify failed\n");
                rc = icsf_to_ock_err(rc, reason);
            }
        }

        if (buffer)
            free(buffer);
        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }
    if (rc != CKR_BUFFER_TOO_SMALL && !(rc == CKR_OK && length_only))
        free_sv_ctx(ctx);

    return rc;
}

CK_RV icsftok_verify_init(STDLL_TokData_t * tokdata,
                          SESSION * session, CK_MECHANISM * mech,
                          CK_OBJECT_HANDLE key)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    struct session_state *session_state;
    SIGN_VERIFY_CONTEXT *ctx = &session->verify_ctx;
    struct icsf_multi_part_context *multi_part_ctx = NULL;
    struct icsf_object_mapping *mapping = NULL;
    CK_RV rc = CKR_OK;
    CK_BBOOL multi = FALSE;
    CK_BBOOL datacaching = FALSE;
    CK_MAC_GENERAL_PARAMS *param;

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        return CKR_SESSION_HANDLE_INVALID;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        return rc;
    }
        rc = tokdata->policy->is_mech_allowed(tokdata->policy, mech,
                                              &mapping->strength,
                                              POLICY_CHECK_VERIFY,
                                              session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: Sign init\n");
        goto done;
    }

    /* Check the mechanism info */
    switch (mech->mechanism) {
    case CKM_RSA_X_509:
    case CKM_RSA_PKCS:
    case CKM_DSA:
    case CKM_ECDSA:
        /* these do not do multipart and do not require
         * a mechanism parameter.
         */
        if (mech->ulParameterLen != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto done;
        }
        multi = FALSE;
        break;
    case CKM_MD5_HMAC:
    case CKM_SHA_1_HMAC:
    case CKM_SHA224_HMAC:
    case CKM_SHA256_HMAC:
    case CKM_SHA384_HMAC:
    case CKM_SHA512_HMAC:
    case CKM_SHA3_224_HMAC:
    case CKM_SHA3_256_HMAC:
    case CKM_SHA3_384_HMAC:
    case CKM_SHA3_512_HMAC:
        /* hmacs can do mulitpart and do not require a
         *  mechanism parameter.
         */
        if (mech->ulParameterLen != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto done;
        }
        multi = TRUE;
        break;
    case CKM_SSL3_MD5_MAC:
    case CKM_SSL3_SHA1_MAC:
        /* can do mulitpart and take a mech parameter */
        param = (CK_MAC_GENERAL_PARAMS *) mech->pParameter;

        if (mech->ulParameterLen != sizeof(CK_MAC_GENERAL_PARAMS) ||
            mech->pParameter == NULL) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto done;
        }
        if (((mech->mechanism == CKM_SSL3_MD5_MAC) && (*param != 16)) ||
            ((mech->mechanism == CKM_SSL3_SHA1_MAC) && (*param != 20))) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto done;
        }

        multi = TRUE;
        break;
    case CKM_MD5_RSA_PKCS:
    case CKM_SHA1_RSA_PKCS:
    case CKM_SHA224_RSA_PKCS:
    case CKM_SHA256_RSA_PKCS:
    case CKM_SHA384_RSA_PKCS:
    case CKM_SHA512_RSA_PKCS:
    case CKM_DSA_SHA1:
    case CKM_ECDSA_SHA1:
    case CKM_ECDSA_SHA224:
    case CKM_ECDSA_SHA256:
    case CKM_ECDSA_SHA384:
    case CKM_ECDSA_SHA512:
        /* these can do mulitpart and require data caching
         * but do not require a mechanism parameter
         */
        if (mech->ulParameterLen != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto done;
        }
        multi = TRUE;
        datacaching = TRUE;
        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
        goto done;
    }

    /* Initialize ctx */
    free_sv_ctx(ctx);

    /* Copy mechanism */
    if (mech->pParameter == NULL || mech->ulParameterLen == 0) {
        ctx->mech.ulParameterLen = 0;
        ctx->mech.pParameter = NULL;
    } else {
        ctx->mech.pParameter = malloc(mech->ulParameterLen);
        if (!ctx->mech.pParameter) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rc = CKR_HOST_MEMORY;
            goto done;
        }
        ctx->mech.ulParameterLen = mech->ulParameterLen;
        memcpy(ctx->mech.pParameter, mech->pParameter, mech->ulParameterLen);
    }
    ctx->mech.mechanism = mech->mechanism;

    /* If the mechanism supports multipart, prepare ctx */
    if (multi) {
        /* Allocate context for multi-part operations */
        if (!(multi_part_ctx = malloc(sizeof(*multi_part_ctx)))) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rc = CKR_HOST_MEMORY;
            goto done;
        }
        ctx->context_len = sizeof(*multi_part_ctx);
        ctx->context = (void *) multi_part_ctx;
        memset(multi_part_ctx, 0, sizeof(*multi_part_ctx));

        /* keep a cache to ensure multiple of blocksize
         * is sent to ICSF.
         */

        ctx->context_free_func = icsf_multi_part_ctx_free;
        ctx->state_unsaveable = TRUE;

        if (datacaching) {
            size_t blocksize;

            rc = icsf_block_size(mech->mechanism, &blocksize);
            if (rc != CKR_OK)
                goto done;
            multi_part_ctx->data_len = blocksize;
            multi_part_ctx->data = malloc(multi_part_ctx->data_len);
            if (!multi_part_ctx->data) {
                TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
                rc = CKR_HOST_MEMORY;
                goto done;
            }
            memset(multi_part_ctx->data, 0, blocksize);
        }
    } else {
        ctx->context_len = 0;
        ctx->context = NULL;
    }

    ctx->key = key;
    ctx->multi = FALSE;
    ctx->active = TRUE;

done:
    if (rc == CKR_OK && tokdata->statistics->increment_func != NULL)
        tokdata->statistics->increment_func(tokdata->statistics,
                                            session->session_info.slotID,
                                            mech, mapping->strength.strength);

    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }

    if (rc != CKR_OK)
        free_sv_ctx(ctx);

    return rc;
}

CK_RV icsftok_verify(STDLL_TokData_t * tokdata,
                     SESSION * session, CK_BYTE * in_data, CK_ULONG in_data_len,
                     CK_BYTE * signature, CK_ULONG sig_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    struct session_state *session_state;
    SIGN_VERIFY_CONTEXT *ctx = &session->verify_ctx;
    struct icsf_object_mapping *mapping = NULL;
    char chain_data[ICSF_CHAINING_DATA_LEN] = { 0, };
    size_t chain_data_len = sizeof(chain_data), slen;
    CK_RV rc = CKR_OK;
    int reason;

    if (ctx->multi == TRUE) {
        TRACE_ERROR("%s\n", ock_err(ERR_OPERATION_ACTIVE));
        rc = CKR_OPERATION_ACTIVE;
        goto done;
    }

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, ctx->key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }

    switch (ctx->mech.mechanism) {
    case CKM_MD5_HMAC:
    case CKM_SHA_1_HMAC:
    case CKM_SHA224_HMAC:
    case CKM_SHA256_HMAC:
    case CKM_SHA384_HMAC:
    case CKM_SHA512_HMAC:
    case CKM_SHA3_224_HMAC:
    case CKM_SHA3_256_HMAC:
    case CKM_SHA3_384_HMAC:
    case CKM_SHA3_512_HMAC:
    case CKM_SSL3_MD5_MAC:
    case CKM_SSL3_SHA1_MAC:
        rc = icsf_hmac_verify(session_state->ld, &reason,
                              &mapping->icsf_object, &ctx->mech, "ONLY",
                              (char *)in_data, in_data_len,
                              (char *)signature, sig_len,
                              chain_data, &chain_data_len);
        if (rc != 0)
            rc = icsf_to_ock_err(rc, reason);

        break;
    case CKM_RSA_X_509:
    case CKM_RSA_PKCS:
    case CKM_DSA:
    case CKM_ECDSA:
        slen = sig_len;
        rc = icsf_public_key_verify(session_state->ld, &reason, FALSE,
                                    &mapping->icsf_object, &ctx->mech,
                                    (char *)in_data, in_data_len,
                                    (char *)signature, &slen);
        sig_len = slen;
        if (rc != 0)
            rc = icsf_to_ock_err(rc, reason);
        break;
    case CKM_MD5_RSA_PKCS:
    case CKM_SHA1_RSA_PKCS:
    case CKM_SHA224_RSA_PKCS:
    case CKM_SHA256_RSA_PKCS:
    case CKM_SHA384_RSA_PKCS:
    case CKM_SHA512_RSA_PKCS:
    case CKM_DSA_SHA1:
    case CKM_ECDSA_SHA1:
    case CKM_ECDSA_SHA224:
    case CKM_ECDSA_SHA256:
    case CKM_ECDSA_SHA384:
    case CKM_ECDSA_SHA512:
        rc = icsf_hash_signverify(session_state->ld, &reason,
                                  &mapping->icsf_object, &ctx->mech,
                                  "ONLY", (char *)in_data, in_data_len,
                                  (char *)signature, &sig_len,
                                  chain_data, &chain_data_len, 1);
        if (rc != 0)
            rc = icsf_to_ock_err(rc, reason);

        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }

    free_sv_ctx(ctx);
    return rc;
}

CK_RV icsftok_verify_update(STDLL_TokData_t * tokdata,
                            SESSION * session, CK_BYTE * in_data,
                            CK_ULONG in_data_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    struct session_state *session_state;
    SIGN_VERIFY_CONTEXT *ctx = &session->verify_ctx;
    struct icsf_object_mapping *mapping = NULL;
    struct icsf_multi_part_context *multi_part_ctx = NULL;
    char chain_data[ICSF_CHAINING_DATA_LEN] = { 0, };
    size_t chain_data_len = sizeof(chain_data);
    CK_RV rc = CKR_OK;
    int reason;
    CK_ULONG total, remain, out_len = 0;
    char *buffer = NULL;

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, ctx->key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }

    /* indicate this is multipart operation and get chain info from ctx.
     * if any mechanisms that cannot do multipart verify come here, they
     * will get an error in switch below.
     */
    ctx->multi = TRUE;
    if (ctx->context) {
        multi_part_ctx = (struct icsf_multi_part_context *) ctx->context;
        if (multi_part_ctx->initiated)
            memcpy(chain_data, multi_part_ctx->chain_data, chain_data_len);
    } else {
        TRACE_ERROR("%s\n", ock_err(ERR_ARGUMENTS_BAD));
        rc = CKR_ARGUMENTS_BAD;
        goto done;
    }

    switch (ctx->mech.mechanism) {
    case CKM_MD5_HMAC:
    case CKM_SHA_1_HMAC:
    case CKM_SHA224_HMAC:
    case CKM_SHA256_HMAC:
    case CKM_SHA384_HMAC:
    case CKM_SHA512_HMAC:
    case CKM_SHA3_224_HMAC:
    case CKM_SHA3_256_HMAC:
    case CKM_SHA3_384_HMAC:
    case CKM_SHA3_512_HMAC:
    case CKM_SSL3_MD5_MAC:
    case CKM_SSL3_SHA1_MAC:
        rc = icsf_hmac_verify(session_state->ld, &reason,
                              &mapping->icsf_object, &ctx->mech,
                              (multi_part_ctx->initiated) ? "MIDDLE" : "FIRST",
                              (char *)in_data, in_data_len, "", 0,
                              chain_data, &chain_data_len);

        if (rc != 0) {
            TRACE_DEVEL("icsf_hmac_verify failed\n");
            rc = icsf_to_ock_err(rc, reason);
        } else {
            multi_part_ctx->initiated = TRUE;
            memcpy(multi_part_ctx->chain_data, chain_data, chain_data_len);
        }
        break;
    case CKM_MD5_RSA_PKCS:
    case CKM_SHA1_RSA_PKCS:
    case CKM_SHA224_RSA_PKCS:
    case CKM_SHA256_RSA_PKCS:
    case CKM_SHA384_RSA_PKCS:
    case CKM_SHA512_RSA_PKCS:
    case CKM_DSA_SHA1:
    case CKM_ECDSA_SHA1:
    case CKM_ECDSA_SHA224:
    case CKM_ECDSA_SHA256:
    case CKM_ECDSA_SHA384:
    case CKM_ECDSA_SHA512:
        /* caching data since ICSF wants in multiple of blocksize */
        if (multi_part_ctx && multi_part_ctx->data) {

            if (in_data_len > SIZE_MAX - multi_part_ctx->used_data_len) {
                TRACE_ERROR("Input length overflow.\n");
                rc = CKR_DATA_LEN_RANGE;
                goto done;
            }
            total = multi_part_ctx->used_data_len + in_data_len;
            remain = total % multi_part_ctx->data_len;

            /* if not enough to meet blocksize, cache and exit. */
            if (total < multi_part_ctx->data_len) {
                if (in_data_len > 0)
                    memcpy(multi_part_ctx->data + multi_part_ctx->used_data_len,
                           (char *)in_data, in_data_len);
                multi_part_ctx->used_data_len += in_data_len;

                rc = CKR_OK;
                goto done;
            } else {
                /* there is at least 1 block */

                out_len = total - remain;

                /* prepare a buffer to send data in */
                if (!(buffer = malloc(out_len))) {
                    TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
                    rc = CKR_HOST_MEMORY;
                    goto done;
                }
                memcpy(buffer, multi_part_ctx->data,
                       multi_part_ctx->used_data_len);
                if (out_len > multi_part_ctx->used_data_len)
                    memcpy(buffer + multi_part_ctx->used_data_len,
                           (char *)in_data,
                           out_len - multi_part_ctx->used_data_len);

                /* copy remainder of data to ctx
                 * for next time. caching.
                 */
                if (remain != 0)
                    memcpy(multi_part_ctx->data,
                           (char *)in_data + (in_data_len - remain), remain);

                multi_part_ctx->used_data_len = remain;
            }
        }

        rc = icsf_hash_signverify(session_state->ld, &reason,
                                  &mapping->icsf_object, &ctx->mech,
                                  (multi_part_ctx->
                                   initiated) ? "MIDDLE" : "FIRST", buffer,
                                  out_len, NULL, NULL, chain_data,
                                  &chain_data_len, 1);

        if (rc != 0) {
            TRACE_DEVEL("icsf_hash_signverify failed\n");
            rc = icsf_to_ock_err(rc, reason);
        } else {
            multi_part_ctx->initiated = TRUE;
            memcpy(multi_part_ctx->chain_data, chain_data, chain_data_len);
        }

        if (buffer)
            free(buffer);

        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }

    if (rc != CKR_OK)
        free_sv_ctx(ctx);

    return rc;
}

CK_RV icsftok_verify_final(STDLL_TokData_t * tokdata,
                           SESSION * session, CK_BYTE * signature,
                           CK_ULONG sig_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    struct session_state *session_state;
    SIGN_VERIFY_CONTEXT *ctx = &session->verify_ctx;
    struct icsf_object_mapping *mapping = NULL;
    struct icsf_multi_part_context *multi_part_ctx = NULL;
    char chain_data[ICSF_CHAINING_DATA_LEN] = { 0, };
    size_t chain_data_len = sizeof(chain_data);
    CK_RV rc = CKR_OK;
    int reason;
    char *buffer = NULL;

    if (!sig_len) {
        TRACE_ERROR("%s\n", ock_err(ERR_ARGUMENTS_BAD));
        rc = CKR_ARGUMENTS_BAD;
        goto done;
    }

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Check if key exists */
    if (!(mapping = bt_get_node_value(&icsf_data->objects, ctx->key))) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }

    /* get the chain data from ctx */
    if (ctx->context) {
        multi_part_ctx = (struct icsf_multi_part_context *) ctx->context;
        memcpy(chain_data, multi_part_ctx->chain_data, chain_data_len);
    } else {
        TRACE_ERROR("%s\n", ock_err(ERR_ARGUMENTS_BAD));
        rc = CKR_ARGUMENTS_BAD;
        goto done;
    }

    switch (ctx->mech.mechanism) {
    case CKM_MD5_HMAC:
    case CKM_SHA_1_HMAC:
    case CKM_SHA224_HMAC:
    case CKM_SHA256_HMAC:
    case CKM_SHA384_HMAC:
    case CKM_SHA512_HMAC:
    case CKM_SHA3_224_HMAC:
    case CKM_SHA3_256_HMAC:
    case CKM_SHA3_384_HMAC:
    case CKM_SHA3_512_HMAC:
    case CKM_SSL3_MD5_MAC:
    case CKM_SSL3_SHA1_MAC:
        /* get the chain data */
        rc = icsf_hmac_verify(session_state->ld, &reason,
                              &mapping->icsf_object, &ctx->mech,
                              multi_part_ctx->initiated ? "LAST" : "ONLY", "",
                              0, (char *)signature, sig_len,
                              chain_data, &chain_data_len);
        if (rc != 0)
            rc = icsf_to_ock_err(rc, reason);

        break;
    case CKM_MD5_RSA_PKCS:
    case CKM_SHA1_RSA_PKCS:
    case CKM_SHA224_RSA_PKCS:
    case CKM_SHA256_RSA_PKCS:
    case CKM_SHA384_RSA_PKCS:
    case CKM_SHA512_RSA_PKCS:
    case CKM_DSA_SHA1:
    case CKM_ECDSA_SHA1:
    case CKM_ECDSA_SHA224:
    case CKM_ECDSA_SHA256:
    case CKM_ECDSA_SHA384:
    case CKM_ECDSA_SHA512:
        /* see if any data left in the cache */
        if (multi_part_ctx && multi_part_ctx->used_data_len) {
            if (!(buffer = malloc(multi_part_ctx->used_data_len))) {
                TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
                rc = CKR_HOST_MEMORY;
                goto done;
            }
            memcpy(buffer, multi_part_ctx->data, multi_part_ctx->used_data_len);
        }

        rc = icsf_hash_signverify(session_state->ld, &reason,
                                  &mapping->icsf_object, &ctx->mech,
                                  multi_part_ctx->initiated ? "LAST" : "ONLY",
                                  (buffer) ? buffer : NULL,
                                  multi_part_ctx->used_data_len,
                                  (char *)signature, &sig_len,
                                  chain_data, &chain_data_len, 1);

        if (rc != 0)
            rc = icsf_to_ock_err(rc, reason);

        if (buffer)
            free(buffer);
        break;
    default:
        TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_INVALID));
        rc = CKR_MECHANISM_INVALID;
    }

done:
    if (mapping) {
        bt_put_node_value(&icsf_data->objects, mapping);
        mapping = NULL;
    }

    free_sv_ctx(ctx);

    return rc;
}

/*
 * Wrap a key and return it as binary data.
 */
CK_RV icsftok_wrap_key(STDLL_TokData_t * tokdata,
                       SESSION * session, CK_MECHANISM_PTR mech,
                       CK_OBJECT_HANDLE wrapping_key, CK_OBJECT_HANDLE key,
                       CK_BYTE_PTR wrapped_key, CK_ULONG_PTR p_wrapped_key_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_BBOOL is_length_only = (wrapped_key == NULL);
    int rc = CKR_OK;
    int reason = 0;
    struct session_state *session_state;
    struct icsf_object_mapping *wrapping_key_mapping = NULL;
    struct icsf_object_mapping *key_mapping = NULL;
    size_t expected_block_size = 0;
    CK_ULONG key_class;
    CK_ATTRIBUTE class_attr = { CKA_CLASS, &key_class, sizeof(key_class) };

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        return CKR_SESSION_HANDLE_INVALID;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        return CKR_USER_NOT_LOGGED_IN;
    }

    /* Check if keys exist */
    wrapping_key_mapping = bt_get_node_value(&icsf_data->objects, wrapping_key);
    key_mapping = bt_get_node_value(&icsf_data->objects, key);
    if (!wrapping_key_mapping || !key_mapping) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }
    rc = tokdata->policy->is_mech_allowed(tokdata->policy, mech,
                                          &wrapping_key_mapping->strength,
                                          POLICY_CHECK_WRAP, session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: Wrap init\n");
        goto done;
    }
    rc = tokdata->policy->is_key_allowed(tokdata->policy,
                                         &key_mapping->strength,
                                         session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: Wrap init\n");
        goto done;
    }

    /* validate mechanism parameters. Only 4 mechanisms support
     * key wrapping in icsf token */
    switch (mech->mechanism) {
    case CKM_DES_CBC_PAD:
    case CKM_DES3_CBC_PAD:
    case CKM_AES_CBC_PAD:
        if ((rc = icsf_block_size(mech->mechanism, &expected_block_size)))
            goto done;

        if (mech->ulParameterLen != expected_block_size ||
            mech->pParameter == NULL) {
            TRACE_ERROR("Invalid mechanism parameter NULL or length: %lu "
                        "(expected %lu)\n",
                        (unsigned long) mech->ulParameterLen,
                        (unsigned long) expected_block_size);
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto done;
        }
        break;
    case CKM_RSA_PKCS:
        if (mech->ulParameterLen != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto done;
        }
        /* CKM_RSA_PKCS can only wrap secret keys, not private keys */
        rc = icsf_get_attribute(session_state->ld, &reason, NULL,
                                &key_mapping->icsf_object, &class_attr, 1);
        if (rc != CKR_OK) {
            TRACE_DEVEL("icsf_get_attribute(CKA_CLASS) failed\n");
            rc = icsf_to_ock_err(rc, reason);
            goto done;
        }
        if (key_class != CKO_SECRET_KEY) {
            TRACE_ERROR("CKM_RSA_PKCS only wraps secret keys.\n");
            rc = CKR_KEY_NOT_WRAPPABLE;
            goto done;
        }
        break;
    default:
        TRACE_ERROR("icsf invalid %lu mechanism for key wrapping\n",
                    mech->mechanism);
        rc = CKR_MECHANISM_INVALID;
        goto done;
    }

    /* Call ICSF service */
    rc = icsf_wrap_key(session_state->ld, &reason, mech,
                       &wrapping_key_mapping->icsf_object,
                       &key_mapping->icsf_object, wrapped_key,
                       p_wrapped_key_len);
    if (rc) {
        if (reason == ICSF_REASON_OUTPUT_PARAMETER_TOO_SHORT) {
            if (is_length_only) {
                /*
                 * Parameter too short is not a problem when
                 * querying the expect output size.
                 */
                rc = CKR_OK;
            } else {
                TRACE_ERROR("%s\n", ock_err(ERR_BUFFER_TOO_SMALL));
                rc = CKR_BUFFER_TOO_SMALL;
            }
        } else {
            TRACE_DEVEL("icsf_wrap_key failed\n");
            rc = icsf_to_ock_err(rc, reason);
            if (rc == CKR_DATA_LEN_RANGE)
                rc = CKR_KEY_SIZE_RANGE;
        }
        goto done;
    }

done:
    if (rc == CKR_OK && tokdata->statistics->increment_func != NULL)
        tokdata->statistics->increment_func(tokdata->statistics,
                                            session->session_info.slotID,
                                            mech,
                                            wrapping_key_mapping->strength.strength);

    if (wrapping_key_mapping) {
        bt_put_node_value(&icsf_data->objects, wrapping_key_mapping);
        wrapping_key_mapping = NULL;
    }
    if (key_mapping) {
        bt_put_node_value(&icsf_data->objects, key_mapping);
        key_mapping = NULL;
    }

    return rc;
}

/*
 * Unwrap a key from binary data and create a new key object.
 */
CK_RV icsftok_unwrap_key(STDLL_TokData_t * tokdata,
                         SESSION * session, CK_MECHANISM_PTR mech,
                         CK_ATTRIBUTE_PTR attrs, CK_ULONG attrs_len,
                         CK_BYTE_PTR wrapped_key, CK_ULONG wrapped_key_len,
                         CK_OBJECT_HANDLE wrapping_key,
                         CK_OBJECT_HANDLE_PTR p_key)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    int rc;
    int reason = 0;
    struct session_state *session_state;
    struct icsf_object_mapping *wrapping_key_mapping = NULL;
    struct icsf_object_mapping *key_mapping = NULL;
    CK_ULONG node_number;
    size_t expected_block_size = 0;
    struct icsf_policy_attr pattr = { 0 };
    CK_ATTRIBUTE_PTR cls_attr;

    rc = check_attribute_array_duplicates(attrs, attrs_len);
    if (rc != CKR_OK)
        return rc;

    /* Check session */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        return CKR_SESSION_HANDLE_INVALID;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        return CKR_USER_NOT_LOGGED_IN;
    }

    /* Check if key exists */
    wrapping_key_mapping = bt_get_node_value(&icsf_data->objects, wrapping_key);
    if (!wrapping_key_mapping) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        return CKR_KEY_HANDLE_INVALID;
    }
    rc = tokdata->policy->is_mech_allowed(tokdata->policy, mech,
                                          &wrapping_key_mapping->strength,
                                          POLICY_CHECK_UNWRAP, session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: Unwrap init\n");
        goto done;
    }


    /* Allocate structure to keep ICSF object information */
    if (!(key_mapping = malloc(sizeof(*key_mapping)))) {
        TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
        rc = CKR_HOST_MEMORY;
        goto done;
    }
    memset(key_mapping, 0, sizeof(*key_mapping));
    key_mapping->session_id = session->handle;

    /* validate mechanism parameters. Only 4 mechanisms support
     * key wrapping in icsf token */
    switch (mech->mechanism) {
    case CKM_DES_CBC_PAD:
    case CKM_DES3_CBC_PAD:
    case CKM_AES_CBC_PAD:
        if ((rc = icsf_block_size(mech->mechanism, &expected_block_size)))
            goto done;

        if (mech->ulParameterLen != expected_block_size ||
            mech->pParameter == NULL) {
            TRACE_ERROR("Invalid mechanism parameter NULL or length: %lu "
                        "(expected %lu)\n",
                        (unsigned long) mech->ulParameterLen,
                        (unsigned long) expected_block_size);
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto done;
        }
        break;
    case CKM_RSA_PKCS:
        if (mech->ulParameterLen != 0) {
            TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto done;
        }
        /* CKM_RSA_PKCS can only unwrap secret keys, not private keys */
        cls_attr = get_attribute_by_type(attrs, attrs_len, CKA_CLASS);
        if (cls_attr == NULL) {
            TRACE_ERROR("CKA_CLASS is required in unwrap template.\n");
            rc = CKR_TEMPLATE_INCOMPLETE;
            goto done;
        }
        if (*((CK_ULONG *) cls_attr->pValue) != CKO_SECRET_KEY) {
            TRACE_ERROR("CKM_RSA_PKCS only unwraps secret keys.\n");
            rc = CKR_ARGUMENTS_BAD;
            goto done;
        }
        break;
    default:
        TRACE_ERROR("icsf invalid %lu mechanism for key wrapping\n",
                    mech->mechanism);
        rc = CKR_MECHANISM_INVALID;
        goto done;
    }

    /* Call ICSF service */
    rc = icsf_unwrap_key(session_state->ld, &reason, mech,
                         &wrapping_key_mapping->icsf_object,
                         wrapped_key, wrapped_key_len,
                         attrs, attrs_len, &key_mapping->icsf_object);
    if (rc) {
        TRACE_DEVEL("icsf_unwrap_key failed\n");
        rc = icsf_to_ock_err(rc, reason);
        goto done;
    }
    pattr.ld = session_state->ld;
    pattr.icsf_object = &key_mapping->icsf_object;
    rc = tokdata->policy->store_object_strength(tokdata->policy,
                                                &key_mapping->strength,
                                                icsf_policy_get_attr, &pattr,
                                                icsf_policy_free_attr, session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: Unwrapped key too weak\n");
        goto done;
    }

    /* Add info about object into session */
    if (!(node_number = bt_node_add(&icsf_data->objects, key_mapping))) {
        TRACE_ERROR("Failed to add object to binary tree.\n");
        rc = CKR_FUNCTION_FAILED;
        goto done;
    }

    /* Use node number as handle */
    *p_key = node_number;

done:
    if (rc == CKR_OK && tokdata->statistics->increment_func != NULL)
        tokdata->statistics->increment_func(tokdata->statistics,
                                            session->session_info.slotID,
                                            mech,
                                            wrapping_key_mapping->strength.strength);

    if (wrapping_key_mapping) {
        bt_put_node_value(&icsf_data->objects, wrapping_key_mapping);
        wrapping_key_mapping = NULL;
    }

    /* If allocated, object must be freed in case of failure */
    if (rc && key_mapping)
        free(key_mapping);

    return rc;
}

/*
 * Fetch CKA_EC_PARAMS from an ICSF object and normalise an ECDH peer public
 * key to a raw uncompressed EC point (0x04 || X || Y), as required by ICSF.
 *
 * The caller supplies the raw or BER-encoded public data in @pub_data /
 * @pub_data_len.  On success, *out_point points to the uncompressed raw point
 * and *out_len is its length.  When *out_allocated is TRUE the buffer was
 * heap-allocated and the caller must free() it; otherwise it is a pointer into
 * @pub_data and must not be freed.
 */
static CK_RV icsf_ecdh_fixup_public_data(LDAP *ld,
                                          struct icsf_object_record *obj,
                                          CK_BYTE *pub_data,
                                          CK_ULONG pub_data_len,
                                          CK_BYTE **out_point,
                                          CK_ULONG *out_len,
                                          CK_BBOOL *out_allocated)
{
    CK_BYTE ec_params_buf[MAX_EC_OID_LEN];
    CK_ATTRIBUTE ec_params_attr = { CKA_EC_PARAMS, ec_params_buf,
                                    sizeof(ec_params_buf) };
    CK_ULONG prime_len = 0;
    CK_ULONG i;
    int reason = 0;
    CK_RV rc;

    /* Fetch CKA_EC_PARAMS directly into the stack buffer */
    rc = icsf_get_attribute(ld, &reason, NULL, obj, &ec_params_attr, 1);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get CKA_EC_PARAMS from base key\n");
        return icsf_to_ock_err(rc, reason);
    }
    if (ec_params_attr.ulValueLen == 0 ||
        ec_params_attr.ulValueLen == CK_UNAVAILABLE_INFORMATION ||
        ec_params_attr.ulValueLen > sizeof(ec_params_buf)) {
        TRACE_ERROR("CKA_EC_PARAMS not available or too large\n");
        return CKR_KEY_TYPE_INCONSISTENT;
    }

    /* Look up prime_len from the curve OID */
    for (i = 0; i < NUMEC; i++) {
        if (der_ec_supported[i].data_size == ec_params_attr.ulValueLen &&
            memcmp(der_ec_supported[i].data, ec_params_attr.pValue,
                   ec_params_attr.ulValueLen) == 0) {
            prime_len = (der_ec_supported[i].prime_bits + 7) / 8;
            break;
        }
    }
    if (prime_len == 0) {
        TRACE_ERROR("EC curve not recognised for ECDH derive\n");
        return CKR_CURVE_NOT_SUPPORTED;
    }

    /* Normalise the public data to a raw uncompressed EC point */
    rc = ec_point_uncompressed_from_public_data(pub_data, pub_data_len,
                                                prime_len,
                                                ec_params_attr.pValue,
                                                ec_params_attr.ulValueLen,
                                                TRUE, out_allocated,
                                                out_point, out_len);
    if (rc != CKR_OK)
        TRACE_ERROR("ec_point_uncompressed_from_public_data failed "
                    "for ECDH derive\n");

    return rc;
}

/*
 * Validate the mechanism parameters of the SSL/TLS derive mechanisms before
 * they are dereferenced. The client and server random values are always
 * 32 bytes long.
 */
static CK_RV icsf_check_ssl_derive_params(CK_MECHANISM_PTR mech)
{
    CK_SSL3_RANDOM_DATA *random_data;
    CK_SSL3_KEY_MAT_PARAMS *km_params;

    switch (mech->mechanism) {
    case CKM_SSL3_MASTER_KEY_DERIVE:
        if (mech->pParameter == NULL ||
            mech->ulParameterLen !=
                            sizeof(CK_SSL3_MASTER_KEY_DERIVE_PARAMS))
            goto invalid;
        random_data = &((CK_SSL3_MASTER_KEY_DERIVE_PARAMS *)
                                            mech->pParameter)->RandomInfo;
        break;
    case CKM_SSL3_KEY_AND_MAC_DERIVE:
    case CKM_TLS_KEY_AND_MAC_DERIVE:
        if (mech->pParameter == NULL ||
            mech->ulParameterLen != sizeof(CK_SSL3_KEY_MAT_PARAMS))
            goto invalid;
        km_params = (CK_SSL3_KEY_MAT_PARAMS *) mech->pParameter;
        if (km_params->pReturnedKeyMaterial == NULL)
            goto invalid;
        /* Export write keys and IVs are limited to 128 bits */
        if (km_params->bIsExport != FALSE &&
            (km_params->ulIVSizeInBits > 128 ||
             km_params->ulKeySizeInBits > 128))
            goto invalid;
        random_data = &km_params->RandomInfo;
        break;
    default:
        return CKR_OK;
    }

    if (random_data->pClientRandom == NULL ||
        random_data->pServerRandom == NULL ||
        random_data->ulClientRandomLen != 32 ||
        random_data->ulServerRandomLen != 32)
        goto invalid;

    return CKR_OK;

invalid:
    TRACE_ERROR("%s\n", ock_err(ERR_MECHANISM_PARAM_INVALID));
    return CKR_MECHANISM_PARAM_INVALID;
}

/*
 * Derive a key from a base key, creating a new key object.
 */
CK_RV icsftok_derive_key(STDLL_TokData_t * tokdata, SESSION * session,
                         CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE hBaseKey,
                         CK_OBJECT_HANDLE_PTR handle, CK_ATTRIBUTE_PTR attrs,
                         CK_ULONG attrs_len)
{
    icsf_private_data_t *icsf_data = tokdata->private_data;
    CK_RV rc = CKR_OK;
    struct session_state *session_state;
    struct icsf_object_mapping *base_key_mapping = NULL;
    CK_ULONG node_number;
    char token_name[sizeof(tokdata->nv_token_data->token_info.label) + 1];
    CK_SSL3_KEY_MAT_PARAMS *params = { 0 };
    unsigned int i;
    int reason = 0;
    struct icsf_policy_attr pattr = { 0 };
    /* For ECDH public data normalisation */
    CK_BYTE *unc_point = NULL;
    CK_ULONG unc_point_len = 0;
    CK_BBOOL unc_allocated = FALSE;
    CK_ECDH1_DERIVE_PARAMS ecdh_norm = { 0 };
    CK_MECHANISM mech_norm = { 0 };

    /* Variable for multiple keys derivation */
    int multiple = 0;
    struct icsf_object_mapping *mappings[4] = { NULL, };
    CK_OBJECT_HANDLE *keys[4] = { NULL, };

    rc = check_attribute_array_duplicates(attrs, attrs_len);
    if (rc != CKR_OK)
        return rc;

    rc = icsf_check_ssl_derive_params(mech);
    if (rc != CKR_OK)
        return rc;

    /* Check type of derivation */
    if (mech->mechanism == CKM_SSL3_KEY_AND_MAC_DERIVE ||
        mech->mechanism == CKM_TLS_KEY_AND_MAC_DERIVE) {
        multiple = 1;
        params = (CK_SSL3_KEY_MAT_PARAMS *) mech->pParameter;
        keys[0] = &params->pReturnedKeyMaterial->hClientMacSecret;
        keys[1] = &params->pReturnedKeyMaterial->hServerMacSecret;
        keys[2] = &params->pReturnedKeyMaterial->hClientKey;
        keys[3] = &params->pReturnedKeyMaterial->hServerKey;
    } else {
        keys[0] = handle;
    }

    /* Check permissions based on attributes and session */
    rc = check_session_permissions(session, attrs, attrs_len);
    if (rc != CKR_OK)
        return rc;

    /* Copy token name from shared memory */
    rc = XProcLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to get process lock.\n");
        return rc;
    }

    strunpad(token_name, (const char *)tokdata->nv_token_data->token_info.label,
             sizeof(tokdata->nv_token_data->token_info.label), ' ');

    rc = XProcUnLock(tokdata);
    if (rc != CKR_OK) {
        TRACE_ERROR("Failed to release process lock.\n");
        return rc;
    }

    /* Allocate structure to keep ICSF object information */
    for (i = 0; i < sizeof(mappings) / sizeof(*mappings); i++) {
        if (!(mappings[i] = malloc(sizeof(*mappings[i])))) {
            TRACE_ERROR("%s\n", ock_err(ERR_HOST_MEMORY));
            rc = CKR_HOST_MEMORY;
            goto done;
        }
        memset(mappings[i], 0, sizeof(*mappings[i]));
        mappings[i]->session_id = session->handle;

        /* If not deriving multiple keys, just one key is needed */
        if (!multiple)
            break;
    }

    /* Get session state */
    if (!(session_state = get_session_state(tokdata, session->handle))) {
        TRACE_ERROR("%s\n", ock_err(ERR_SESSION_HANDLE_INVALID));
        rc = CKR_SESSION_HANDLE_INVALID;
        goto done;
    }

    /* check ldap handle */
    if (session_state->ld == NULL) {
        TRACE_ERROR("No LDAP handle.\n");
        rc = CKR_USER_NOT_LOGGED_IN;
        goto done;
    }

    /* Convert the OCK_CK_OBJECT_HANDLE_PTR to ICSF */
    base_key_mapping = bt_get_node_value(&icsf_data->objects, hBaseKey);
    if (!base_key_mapping) {
        TRACE_ERROR("%s\n", ock_err(ERR_KEY_HANDLE_INVALID));
        rc = CKR_KEY_HANDLE_INVALID;
        goto done;
    }
    rc = tokdata->policy->is_mech_allowed(tokdata->policy, mech,
                                          &base_key_mapping->strength,
                                          POLICY_CHECK_DERIVE, session);
    if (rc != CKR_OK) {
        TRACE_ERROR("POLICY VIOLATION: Derive key\n");
        goto done;
    }

    /*
     * ICSF expects the ECDH peer public key in pPublicData as a raw
     * uncompressed EC point (0x04 || X || Y).  Normalise it before
     * calling ICSF in case the caller supplied it in another form.
     */
    if (mech->mechanism == CKM_ECDH1_DERIVE) {
        CK_ECDH1_DERIVE_PARAMS *ecdh_params =
                        (CK_ECDH1_DERIVE_PARAMS *)mech->pParameter;

        if (!ecdh_params || !ecdh_params->pPublicData ||
            ecdh_params->ulPublicDataLen == 0) {
            TRACE_ERROR("Missing ECDH public data\n");
            rc = CKR_MECHANISM_PARAM_INVALID;
            goto done;
        }

        rc = icsf_ecdh_fixup_public_data(session_state->ld,
                                         &base_key_mapping->icsf_object,
                                         ecdh_params->pPublicData,
                                         ecdh_params->ulPublicDataLen,
                                         &unc_point, &unc_point_len,
                                         &unc_allocated);
        if (rc != CKR_OK)
            goto done;

        /* Build a local copy of the mechanism with the normalised point */
        ecdh_norm = *ecdh_params;
        ecdh_norm.pPublicData = unc_point;
        ecdh_norm.ulPublicDataLen = unc_point_len;
        mech_norm = *mech;
        mech_norm.pParameter = &ecdh_norm;
        mech = &mech_norm;
    }

    /* Call ICSF service */
    if (!multiple) {
        rc = icsf_derive_key(session_state->ld, &reason, mech,
                             &base_key_mapping->icsf_object,
                             &mappings[0]->icsf_object, attrs, attrs_len);
        if (rc) {
            rc = icsf_to_ock_err(rc, reason);
            goto done;
        }
        pattr.ld = session_state->ld;
        pattr.icsf_object = &mappings[0]->icsf_object;
        rc = tokdata->policy->store_object_strength(tokdata->policy,
                                                    &mappings[0]->strength,
                                                    icsf_policy_get_attr,
                                                    &pattr,
                                                    icsf_policy_free_attr,
                                                    session);
        if (rc != CKR_OK) {
            TRACE_ERROR("POLICY VIOLATION: Derived key too weak\n");
            goto done;
        }
    } else {
        rc = icsf_derive_multiple_keys(session_state->ld, &reason,
                                       mech, &base_key_mapping->icsf_object,
                                       attrs, attrs_len,
                                       &mappings[0]->icsf_object,
                                       &mappings[1]->icsf_object,
                                       &mappings[2]->icsf_object,
                                       &mappings[3]->icsf_object,
                                       params->pReturnedKeyMaterial->pIVClient,
                                       params->pReturnedKeyMaterial->pIVServer);
        if (rc) {
            rc = icsf_to_ock_err(rc, reason);
            goto done;
        }
        pattr.ld = session_state->ld;
        for (i = 0; i < 4; ++i) {
            pattr.icsf_object = &mappings[i]->icsf_object;
            rc = tokdata->policy->store_object_strength(tokdata->policy,
                                                        &mappings[i]->strength,
                                                        icsf_policy_get_attr,
                                                        &pattr,
                                                        icsf_policy_free_attr,
                                                        session);
            if (rc != CKR_OK) {
                TRACE_ERROR("POLICY VIOLATION: Derived key too weak\n");
                goto done;
            }
        }
    }
    

    for (i = 0; i < sizeof(mappings) / sizeof(*mappings); i++) {
        /* Add info about object into session */
        if (!(node_number = bt_node_add(&icsf_data->objects, mappings[i]))) {
            TRACE_ERROR("Failed to add object to binary tree.\n");
            rc = CKR_FUNCTION_FAILED;
            goto done;
        }

        /* Use node number as handle */
        *keys[i] = node_number;

        /* If not deriving multiple keys, just one key is returned */
        if (!multiple)
            break;
    }

done:
    if (unc_allocated && unc_point != NULL)
        free(unc_point);

    if (rc == CKR_OK && tokdata->statistics->increment_func != NULL)
        tokdata->statistics->increment_func(tokdata->statistics,
                                            session->session_info.slotID,
                                            mech,
                                            base_key_mapping->strength.strength);

    if (base_key_mapping) {
        bt_put_node_value(&icsf_data->objects, base_key_mapping);
        base_key_mapping = NULL;
    }

    /* If allocated, object must be freed in case of failure */
    if (rc) {
        for (i = 0; i < sizeof(mappings) / sizeof(*mappings); i++)
            if (mappings[i])
                free(mappings[i]);
    }

    return rc;
}

CK_RV token_specific_sha_init(STDLL_TokData_t *tokdata, DIGEST_CONTEXT *ctx,
                              CK_MECHANISM *mech)
{
    return openssl_specific_sha_init(tokdata, ctx, mech);
}

CK_RV token_specific_sha(STDLL_TokData_t *tokdata, DIGEST_CONTEXT *ctx,
                         CK_BYTE *in_data, CK_ULONG in_data_len,
                         CK_BYTE *out_data, CK_ULONG *out_data_len)
{
    return openssl_specific_sha(tokdata, ctx, in_data, in_data_len,
                                out_data, out_data_len);
}

CK_RV token_specific_sha_update(STDLL_TokData_t *tokdata, DIGEST_CONTEXT *ctx,
                                CK_BYTE *in_data, CK_ULONG in_data_len)
{
    return openssl_specific_sha_update(tokdata, ctx, in_data, in_data_len);
}

CK_RV token_specific_sha_final(STDLL_TokData_t *tokdata, DIGEST_CONTEXT *ctx,
                               CK_BYTE *out_data, CK_ULONG *out_data_len)
{
    return openssl_specific_sha_final(tokdata, ctx, out_data, out_data_len);
}

