/*
 * New cryptographic library (ncrypt.dll)
 *
 * Copyright 2016 Alex Henrie
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

#include <stdarg.h>
#include <stdlib.h>

#include "ntstatus.h"
#include "windef.h"
#include "winbase.h"
#include "ncrypt.h"
#include "bcrypt.h"
#include "wine/debug.h"

WINE_DEFAULT_DEBUG_CHANNEL(ncrypt);

enum algid
{
    /* symmetric */
    AES,
    /* asymmetric */
    RSA,
    DSA,
    ECDSA,
    ECDSA_P256,
    ECDSA_P384,
    ECDSA_P521,
};

enum object_type
{
    KEY,
    PROVIDER,
};

struct object_property
{
    WCHAR *key;
    DWORD  value_size;
    void  *value;
};

struct object
{
    enum object_type        type;
    LONG                    refs;
    DWORD                   num_properties;
    struct object_property *properties;
};

struct key
{
    struct object     obj;
    enum algid        algid;
    BCRYPT_KEY_HANDLE handle;
};

struct provider
{
    struct object obj;
};

static SECURITY_STATUS map_ntstatus(NTSTATUS status)
{
    switch (status)
    {
    case STATUS_INVALID_HANDLE:    return NTE_INVALID_HANDLE;
    case STATUS_INVALID_SIGNATURE: return NTE_BAD_SIGNATURE;
    case STATUS_SUCCESS:           return ERROR_SUCCESS;
    case STATUS_INVALID_PARAMETER: return NTE_INVALID_PARAMETER;
    case STATUS_NO_MEMORY:         return NTE_NO_MEMORY;
    case STATUS_NOT_SUPPORTED:     return NTE_NOT_SUPPORTED;
    case NTE_BAD_DATA:             return NTE_BAD_DATA;
    case STATUS_BUFFER_TOO_SMALL:  return NTE_BUFFER_TOO_SMALL;
    default:
        FIXME("unhandled status %#lx\n", status);
        return NTE_INTERNAL_ERROR;
    }
}

static struct key *allocate_key(void)
{
    struct key *ret;
    if (!(ret = calloc(1, sizeof(*ret)))) return NULL;
    ret->obj.type = KEY;
    ret->obj.refs = 1;
    return ret;
}

static struct provider *allocate_provider(void)
{
    struct provider *ret;
    if (!(ret = calloc(1, sizeof(*ret)))) return NULL;
    ret->obj.type = PROVIDER;
    ret->obj.refs = 1;
    return ret;
}

static void provider_addref(NCRYPT_PROV_HANDLE handle)
{
    struct provider *provider = (struct provider *)handle;
    InterlockedIncrement(&provider->obj.refs);
}

static struct object_property *get_object_property(struct object *object, const WCHAR *name)
{
    unsigned int i;
    for (i = 0; i < object->num_properties; i++)
    {
        struct object_property *property = &object->properties[i];
        if (property->key && !lstrcmpW(property->key, name)) return property;
    }
    return NULL;
}

struct object_property *add_object_property(struct object *object, const WCHAR *name)
{
    struct object_property *property;

    if (!object->num_properties)
    {
        if (!(object->properties = malloc(sizeof(*property))))
        {
            ERR("Error allocating memory.\n");
            return NULL;
        }
        property = &object->properties[object->num_properties++];
    }
    else
    {
        struct object_property *tmp;
        if (!(tmp = realloc(object->properties, sizeof(*property) * (object->num_properties + 1))))
        {
            ERR("Error allocating memory.\n");
            return NULL;
        }
        object->properties = tmp;
        property = &object->properties[object->num_properties++];
    }

    memset(property, 0, sizeof(*property));
    if (!(property->key = wcsdup(name)))
    {
        ERR("Error allocating memory.\n");
        return NULL;
    }

    return property;
}

static SECURITY_STATUS set_object_property(struct object *object, const WCHAR *name, BYTE *value, DWORD value_size)
{
    struct object_property *property = get_object_property(object, name);
    void *tmp;

    if (!property && !(property = add_object_property(object, name))) return NTE_NO_MEMORY;

    property->value_size = value_size;
    if (!(tmp = realloc(property->value, value_size)))
    {
        ERR("Error allocating memory.\n");
        free(property->key);
        property->key = NULL;
        return NTE_NO_MEMORY;
    }

    property->value = tmp;
    memcpy(property->value, value, value_size);

    return ERROR_SUCCESS;
}

/* Releases the properties, and the provider reference a key holds, then the object itself. */
static void free_object(struct object *object)
{
    unsigned int i;

    for (i = 0; i < object->num_properties; i++)
    {
        if (object->properties[i].key && object->properties[i].value &&
            !wcscmp(object->properties[i].key, NCRYPT_PROVIDER_HANDLE_PROPERTY))
            NCryptFreeObject(*(NCRYPT_HANDLE *)object->properties[i].value);

        free(object->properties[i].key);
        free(object->properties[i].value);
    }
    free(object->properties);
    free(object);
}

/* Frees a key that failed half way through being built, with its BCrypt key if it has one. */
static void free_partial_key(struct key *key)
{
    if (key->handle) BCryptDestroyKey(key->handle);
    free_object(&key->obj);
}

static struct key *create_key_object(enum algid algid, NCRYPT_PROV_HANDLE provider)
{
    NCRYPT_SUPPORTED_LENGTHS supported_lengths = {512, 16384, 8, 1024};
    DWORD block_length = 128, signature_length = 128, export_policy = 0, usage = NCRYPT_ALLOW_ALL_USAGES, key_type = 0;
    const WCHAR *alg_name;
    DWORD alg_name_size;
    struct key *key;

    switch (algid)
    {
    case RSA:
        alg_name = BCRYPT_RSA_ALGORITHM;
        alg_name_size = sizeof(BCRYPT_RSA_ALGORITHM);
        break;
    case ECDSA_P256:
        alg_name = BCRYPT_ECDSA_P256_ALGORITHM;
        alg_name_size = sizeof(BCRYPT_ECDSA_P256_ALGORITHM);
        break;
    case ECDSA_P384:
        alg_name = BCRYPT_ECDSA_P384_ALGORITHM;
        alg_name_size = sizeof(BCRYPT_ECDSA_P384_ALGORITHM);
        break;
    case ECDSA_P521:
        alg_name = BCRYPT_ECDSA_P521_ALGORITHM;
        alg_name_size = sizeof(BCRYPT_ECDSA_P521_ALGORITHM);
        break;
    default:
        ERR("Invalid algid %#x\n", algid);
        return NULL;
    }

    if (!(key = allocate_key())) return NULL;
    key->algid = algid;

    if (set_object_property(&key->obj, NCRYPT_ALGORITHM_PROPERTY, (BYTE *)alg_name, alg_name_size)) goto fail;
    if (algid == RSA)
    {
        if (set_object_property(&key->obj, NCRYPT_ALGORITHM_GROUP_PROPERTY, (BYTE *)BCRYPT_RSA_ALGORITHM,
                                sizeof(BCRYPT_RSA_ALGORITHM))) goto fail;
        if (set_object_property(&key->obj, NCRYPT_LENGTHS_PROPERTY, (BYTE *)&supported_lengths,
                                sizeof(supported_lengths))) goto fail;
        if (set_object_property(&key->obj, NCRYPT_BLOCK_LENGTH_PROPERTY, (BYTE *)&block_length,
                                sizeof(block_length))) goto fail;
        if (set_object_property(&key->obj, BCRYPT_SIGNATURE_LENGTH, (BYTE *)&signature_length,
                                sizeof(signature_length))) goto fail;
    }
    else if (set_object_property(&key->obj, NCRYPT_ALGORITHM_GROUP_PROPERTY, (BYTE *)BCRYPT_ECDSA_ALGORITHM,
                                 sizeof(BCRYPT_ECDSA_ALGORITHM))) goto fail;

    if (set_object_property(&key->obj, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&export_policy,
                            sizeof(export_policy))) goto fail;
    if (set_object_property(&key->obj, NCRYPT_KEY_USAGE_PROPERTY, (BYTE *)&usage, sizeof(usage))) goto fail;
    if (set_object_property(&key->obj, NCRYPT_KEY_TYPE_PROPERTY, (BYTE *)&key_type, sizeof(key_type))) goto fail;
    /* The reference is taken only once the property that free_object releases it through exists. */
    if (set_object_property(&key->obj, NCRYPT_PROVIDER_HANDLE_PROPERTY, (BYTE *)&provider, sizeof(provider)))
        goto fail;
    provider_addref(provider);
    return key;

fail:
    ERR("Error allocating memory\n");
    free_object(&key->obj);
    return NULL;
}

/* Records the length of a key whose BCrypt key exists; on failure frees the whole key. */
static SECURITY_STATUS set_key_length(struct key *key, DWORD bitlen)
{
    SECURITY_STATUS ret;

    if ((ret = set_object_property(&key->obj, NCRYPT_LENGTH_PROPERTY, (BYTE *)&bitlen, sizeof(bitlen))) ||
        (ret = set_object_property(&key->obj, BCRYPT_PUBLIC_KEY_LENGTH, (BYTE *)&bitlen, sizeof(bitlen))))
        free_partial_key(key);
    return ret;
}

SECURITY_STATUS WINAPI NCryptCreatePersistedKey(NCRYPT_PROV_HANDLE provider, NCRYPT_KEY_HANDLE *handle,
                                                const WCHAR *algid, const WCHAR *name, DWORD keyspec, DWORD flags)
{
    struct key *key;
    DWORD bitlen;
    NTSTATUS status;
    SECURITY_STATUS ret;
    BCRYPT_ALG_HANDLE alg;

    TRACE("(%#Ix, %p, %s, %s, %#lx, %#lx)\n", provider, handle, wine_dbgstr_w(algid), wine_dbgstr_w(name),
          keyspec, flags);

    if (!provider) return NTE_INVALID_HANDLE;
    if (!algid) return HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER);
    if (name) FIXME("Persistent keys are not supported\n");

    if (!wcsicmp(algid, BCRYPT_RSA_ALGORITHM))
    {
        if (!(key = create_key_object(RSA, provider))) return NTE_NO_MEMORY;
        alg = BCRYPT_RSA_ALG_HANDLE;
        bitlen = 1024;
    }
    else if (!wcsicmp(algid, BCRYPT_ECDSA_P256_ALGORITHM))
    {
        if (!(key = create_key_object(ECDSA_P256, provider))) return NTE_NO_MEMORY;
        alg = BCRYPT_ECDSA_P256_ALG_HANDLE;
        bitlen = 256;
    }
    else if (!wcsicmp(algid, BCRYPT_ECDSA_P384_ALGORITHM))
    {
        if (!(key = create_key_object(ECDSA_P384, provider))) return NTE_NO_MEMORY;
        alg = BCRYPT_ECDSA_P384_ALG_HANDLE;
        bitlen = 384;
    }
    else if (!wcsicmp(algid, BCRYPT_ECDSA_P521_ALGORITHM))
    {
        if (!(key = create_key_object(ECDSA_P521, provider))) return NTE_NO_MEMORY;
        alg = BCRYPT_ECDSA_P521_ALG_HANDLE;
        bitlen = 521;
    }
    else
    {
        FIXME("Algorithm not handled %s\n", wine_dbgstr_w(algid));
        return NTE_NOT_SUPPORTED;
    }

    if ((status = BCryptGenerateKeyPair(alg, &key->handle, bitlen, 0)))
    {
        free_object(&key->obj);
        return map_ntstatus(status);
    }
    if ((ret = set_key_length(key, bitlen))) return ret;

    *handle = (NCRYPT_KEY_HANDLE)key;
    return ERROR_SUCCESS;
}

SECURITY_STATUS WINAPI NCryptDecrypt(NCRYPT_KEY_HANDLE handle, BYTE *input, DWORD insize, void *padding, BYTE *output,
                                     DWORD outsize, DWORD *result, DWORD flags)
{
    struct key *key = (struct key *)handle;
    NTSTATUS status;

    TRACE("(%#Ix, %p, %lu, %p, %p, %lu, %p, %#lx)\n", handle, input, insize, padding, output, outsize, result, flags);

    if (key->obj.type != KEY) return NTE_INVALID_HANDLE;

    status = BCryptDecrypt(key->handle, input, insize, padding, NULL, 0, output, outsize, result, flags);
    return map_ntstatus(status);
}

SECURITY_STATUS WINAPI NCryptDeleteKey(NCRYPT_KEY_HANDLE key, DWORD flags)
{
    FIXME("(%#Ix, %#lx): stub\n", key, flags);
    return NTE_NOT_SUPPORTED;
}

SECURITY_STATUS WINAPI NCryptEncrypt(NCRYPT_KEY_HANDLE handle, BYTE *input, DWORD insize, void *padding, BYTE *output,
                                     DWORD outsize, DWORD *result, DWORD flags)
{
    struct key *key = (struct key *)handle;
    NTSTATUS status;

    TRACE("(%#Ix, %p, %lu, %p, %p, %lu, %p, %#lx)\n", handle, input, insize, padding, output, outsize, result, flags);

    if (flags & ~(NCRYPT_NO_PADDING_FLAG | NCRYPT_PAD_OAEP_FLAG | NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG))
    {
        FIXME("Flags %lx not supported\n", flags);
        return NTE_BAD_FLAGS;
    }
    if (key->obj.type != KEY) return NTE_INVALID_HANDLE;

    status = BCryptEncrypt(key->handle, input, insize, padding, NULL, 0, output, outsize, result, flags);
    return map_ntstatus(status);
}

SECURITY_STATUS WINAPI NCryptEnumAlgorithms(NCRYPT_PROV_HANDLE provider, DWORD alg_ops,
                                            DWORD *alg_count, NCryptAlgorithmName **alg_list, DWORD flags)
{
    FIXME("(%#Ix, %#lx, %p, %p, %#lx): stub\n", provider, alg_ops, alg_count, alg_list, flags);
    return NTE_NOT_SUPPORTED;
}

SECURITY_STATUS WINAPI NCryptEnumKeys(NCRYPT_PROV_HANDLE provider, const WCHAR *scope,
                                      NCryptKeyName **key_name, PVOID *enum_state, DWORD flags)
{
    FIXME("(%#Ix, %p, %p, %p, %#lx): stub\n", provider, scope, key_name, enum_state, flags);
    return NTE_NOT_SUPPORTED;
}

SECURITY_STATUS WINAPI NCryptFinalizeKey(NCRYPT_KEY_HANDLE handle, DWORD flags)
{
    struct key *key = (struct key *)handle;
    DWORD key_length;
    struct object_property *prop;
    NTSTATUS status;

    TRACE("(%#Ix, %#lx)\n", handle, flags);

    if (!key || key->obj.type != KEY) return NTE_INVALID_HANDLE;

    if (!(prop = get_object_property(&key->obj, NCRYPT_LENGTH_PROPERTY))) return NTE_INVALID_HANDLE;
    key_length = *(DWORD *)prop->value;
    status = BCryptSetProperty(key->handle, BCRYPT_KEY_LENGTH, (UCHAR *)&key_length, sizeof(key_length), 0);
    if (status != STATUS_SUCCESS)
    {
        ERR("Error setting key length property\n");
        return map_ntstatus(status);
    }

    status = BCryptFinalizeKeyPair(key->handle, 0);
    if (status != STATUS_SUCCESS)
    {
        ERR("Error finalizing key pair\n");
        return map_ntstatus(status);
    }

    return ERROR_SUCCESS;
}

SECURITY_STATUS WINAPI NCryptFreeBuffer(PVOID buf)
{
    FIXME("(%p): stub\n", buf);
    return NTE_NOT_SUPPORTED;
}

SECURITY_STATUS WINAPI NCryptFreeObject(NCRYPT_HANDLE handle)
{
    struct object *object = (struct object *)handle;
    SECURITY_STATUS ret = STATUS_SUCCESS;

    TRACE("(%#Ix)\n", handle);

    if (!object)
    {
        WARN("invalid handle %#Ix\n", handle);
        return NTE_INVALID_HANDLE;
    }

    switch (object->type)
    {
    case KEY:
    {
        struct key *key = (struct key *)object;
        if ((ret = map_ntstatus( BCryptDestroyKey(key->handle) ))) return ret;
        break;
    }
    case PROVIDER:
        if (InterlockedDecrement(&object->refs)) return 0;
        break;

    default:
        WARN("invalid handle %#Ix\n", handle);
        return NTE_INVALID_HANDLE;
    }

    free_object(object);
    return ret;
}

SECURITY_STATUS WINAPI NCryptGetProperty(NCRYPT_HANDLE handle, const WCHAR *name, BYTE *output,
                                         DWORD outsize, DWORD *result, DWORD flags)
{
    struct object *object = (struct object *)handle;
    const struct object_property *property;

    TRACE("(%#Ix, %s, %p, %lu, %p, %#lx)\n", handle, wine_dbgstr_w(name), output, outsize, result, flags);
    if (flags) FIXME("flags %#lx not supported\n", flags);

    if (!object) return NTE_INVALID_HANDLE;
    if (!(property = get_object_property(object, name)))
    {
        /* A key from a blob with a named-curve magic has no curve name property on Windows. */
        if (object->type == KEY && ((struct key *)object)->algid >= ECDSA_P256 && !wcscmp(name, BCRYPT_ECC_CURVE_NAME))
            return NTE_NOT_FOUND;
        return NTE_INVALID_PARAMETER;
    }

    *result = property->value_size;
    if (!output) return ERROR_SUCCESS;
    if (outsize < property->value_size) return NTE_BUFFER_TOO_SMALL;

    memcpy(output, property->value, property->value_size);
    if (!wcscmp(name, NCRYPT_PROVIDER_HANDLE_PROPERTY))
        provider_addref(*(NCRYPT_PROV_HANDLE*)property->value);
    return ERROR_SUCCESS;
}

/* The named curves CNG knows. */
static const WCHAR *const known_curves[] =
{
    L"brainpoolP160r1", L"brainpoolP160t1", L"brainpoolP192r1", L"brainpoolP192t1", L"brainpoolP224r1",
    L"brainpoolP224t1", L"brainpoolP256r1", L"brainpoolP256t1", L"brainpoolP320r1", L"brainpoolP320t1",
    L"brainpoolP384r1", L"brainpoolP384t1", L"brainpoolP512r1", L"brainpoolP512t1", L"curve25519",
    L"ec192wapi", L"nistP192", L"nistP224", L"nistP256", L"nistP384", L"nistP521", L"numsP256t1",
    L"numsP384t1", L"numsP512t1", L"secP160k1", L"secP160r1", L"secP160r2", L"secP192k1", L"secP192r1",
    L"secP224k1", L"secP224r1", L"secP256k1", L"secP256r1", L"secP384r1", L"secP521r1", L"wtls12", L"wtls7",
    L"wtls9", L"x962P192v1", L"x962P192v2", L"x962P192v3", L"x962P239v1", L"x962P239v2", L"x962P239v3",
    L"x962P256v1",
};

/* The named curves a generic ECDSA blob can be imported on. */
static const struct
{
    const WCHAR      *name;
    enum algid        algid;
    BCRYPT_ALG_HANDLE alg;
    ULONG             public_magic;
    ULONG             private_magic;
    DWORD             key_size;
    DWORD             bitlen;
    const WCHAR      *curve_property;
}
ecdsa_curves[] =
{
    {L"nistP256", ECDSA_P256, BCRYPT_ECDSA_P256_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P256_MAGIC,
     BCRYPT_ECDSA_PRIVATE_P256_MAGIC, 32, 256, L"nistP256"},
    {L"secP256r1", ECDSA_P256, BCRYPT_ECDSA_P256_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P256_MAGIC,
     BCRYPT_ECDSA_PRIVATE_P256_MAGIC, 32, 256, L"nistP256"},
    {L"x962P256v1", ECDSA_P256, BCRYPT_ECDSA_P256_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P256_MAGIC,
     BCRYPT_ECDSA_PRIVATE_P256_MAGIC, 32, 256, L"nistP256"},
    {L"nistP384", ECDSA_P384, BCRYPT_ECDSA_P384_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P384_MAGIC,
     BCRYPT_ECDSA_PRIVATE_P384_MAGIC, 48, 384, L"nistP384"},
    {L"secP384r1", ECDSA_P384, BCRYPT_ECDSA_P384_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P384_MAGIC,
     BCRYPT_ECDSA_PRIVATE_P384_MAGIC, 48, 384, L"nistP384"},
    {L"nistP521", ECDSA_P521, BCRYPT_ECDSA_P521_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P521_MAGIC,
     BCRYPT_ECDSA_PRIVATE_P521_MAGIC, 66, 521, L"nistP521"},
    {L"secP521r1", ECDSA_P521, BCRYPT_ECDSA_P521_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P521_MAGIC,
     BCRYPT_ECDSA_PRIVATE_P521_MAGIC, 66, 521, L"nistP521"},
};

/* A generic ECC blob names its curve in the parameters, as .NET's ECDsaCng.ImportParameters passes it.
 * A missing or malformed name, or a known curve Wine cannot import on, gives NTE_NOT_SUPPORTED, as on
 * Windows; an unknown curve name gives NTE_INVALID_PARAMETER. On success *curve indexes ecdsa_curves. */
static SECURITY_STATUS check_generic_curve_params(const NCryptBufferDesc *params, unsigned int *curve)
{
    const NCryptBuffer *buffer = NULL;
    const WCHAR *name;
    ULONG i, len;

    if (!params || params->ulVersion != NCRYPTBUFFER_VERSION || !params->cBuffers || !params->pBuffers)
        return NTE_NOT_SUPPORTED;
    for (i = 0; i < params->cBuffers; i++)
    {
        if (params->pBuffers[i].BufferType != NCRYPTBUFFER_ECC_CURVE_NAME) continue;
        buffer = &params->pBuffers[i];
        break;
    }
    if (!buffer || !(name = buffer->pvBuffer) || !buffer->cbBuffer || buffer->cbBuffer % sizeof(WCHAR))
        return NTE_NOT_SUPPORTED;
    for (len = 0; len < buffer->cbBuffer / sizeof(WCHAR); len++) if (!name[len]) break;
    if (len == buffer->cbBuffer / sizeof(WCHAR)) return NTE_NOT_SUPPORTED;

    for (i = 0; i < ARRAY_SIZE(known_curves); i++) if (!wcsicmp(name, known_curves[i])) break;
    if (i == ARRAY_SIZE(known_curves)) return NTE_INVALID_PARAMETER;
    for (i = 0; i < ARRAY_SIZE(ecdsa_curves); i++)
    {
        if (wcsicmp(name, ecdsa_curves[i].name)) continue;
        *curve = i;
        return ERROR_SUCCESS;
    }
    return NTE_NOT_SUPPORTED;
}

static BOOL is_rsa_blob_type(const WCHAR *type)
{
    return !wcscmp(type, BCRYPT_RSAPUBLIC_BLOB) || !wcscmp(type, BCRYPT_RSAPRIVATE_BLOB) ||
           !wcscmp(type, BCRYPT_RSAFULLPRIVATE_BLOB);
}

/* The status Windows returns for a blob with a named-curve magic under the given blob type, or ERROR_SUCCESS. */
static SECURITY_STATUS check_named_curve_blob_type(const WCHAR *type, BOOL private)
{
    if (!type) return NTE_INVALID_PARAMETER;
    if (is_rsa_blob_type(type)) return NTE_BAD_DATA;
    if (private)
    {
        if (!wcscmp(type, BCRYPT_ECCPRIVATE_BLOB) || !wcscmp(type, BCRYPT_PRIVATE_KEY_BLOB)) return ERROR_SUCCESS;
        return NTE_INVALID_PARAMETER;
    }
    if (!wcscmp(type, BCRYPT_ECCPUBLIC_BLOB) || !wcscmp(type, BCRYPT_PUBLIC_KEY_BLOB)) return ERROR_SUCCESS;
    if (!wcscmp(type, BCRYPT_PRIVATE_KEY_BLOB) || !wcscmp(type, BCRYPT_ECCPRIVATE_BLOB)) return NTE_NOT_SUPPORTED;
    return NTE_INVALID_PARAMETER;
}

/* The number of bits in a big-endian number, counted from its first non-zero bit. */
static DWORD bit_length(const BYTE *value, DWORD size)
{
    DWORD i, bits;
    BYTE top;

    for (i = 0; i < size; i++) if (value[i]) break;
    if (i == size) return 0;
    for (top = value[i], bits = 0; top; top >>= 1) bits++;
    return (size - i - 1) * 8 + bits;
}

/* Imports an ECDSA key from a blob with a named-curve magic. A key imported from a generic blob reports the
 * algorithm "ECDSA" and its curve name, as on Windows; pass the name as curve_name, or NULL for a blob that
 * had a named-curve magic. bitlen is the key length the key reports. */
static SECURITY_STATUS import_ecdsa_key(NCRYPT_PROV_HANDLE provider, enum algid algid, BCRYPT_ALG_HANDLE alg,
                                        BOOL private, const WCHAR *curve_name, DWORD bitlen, BYTE *data,
                                        DWORD datasize, struct key **ret_key)
{
    SECURITY_STATUS ret;
    NTSTATUS status;
    struct key *key;

    if (!(key = create_key_object(algid, provider))) return NTE_NO_MEMORY;

    status = BCryptImportKeyPair(alg, NULL, private ? BCRYPT_ECCPRIVATE_BLOB : BCRYPT_ECCPUBLIC_BLOB,
                                 &key->handle, data, datasize, 0);
    if (status != STATUS_SUCCESS)
    {
        WARN("Error importing key pair %#lx\n", status);
        free_object(&key->obj);
        return map_ntstatus(status);
    }

    if (curve_name &&
        ((ret = set_object_property(&key->obj, NCRYPT_ALGORITHM_PROPERTY, (BYTE *)BCRYPT_ECDSA_ALGORITHM,
                                    sizeof(BCRYPT_ECDSA_ALGORITHM))) ||
         (ret = set_object_property(&key->obj, BCRYPT_ECC_CURVE_NAME, (BYTE *)curve_name,
                                    (wcslen(curve_name) + 1) * sizeof(WCHAR)))))
    {
        free_partial_key(key);
        return ret;
    }
    if ((ret = set_key_length(key, bitlen))) return ret;
    *ret_key = key;
    return ERROR_SUCCESS;
}

SECURITY_STATUS WINAPI NCryptImportKey(NCRYPT_PROV_HANDLE provider, NCRYPT_KEY_HANDLE decrypt_key,
                                       const WCHAR *type, NCryptBufferDesc *params, NCRYPT_KEY_HANDLE *handle,
                                       BYTE *data, DWORD datasize, DWORD flags)
{
    BCRYPT_KEY_BLOB *header = (BCRYPT_KEY_BLOB *)data;
    SECURITY_STATUS ret;
    struct key *key;
    ULONG i;

    TRACE("(%#Ix, %#Ix, %s, %p, %p, %p, %lu, %#lx)\n", provider, decrypt_key, wine_dbgstr_w(type),
          params, handle, data, datasize, flags);

    if (decrypt_key)
    {
        FIXME("Key blob decryption not implemented\n");
        return NTE_NOT_SUPPORTED;
    }
    if (params && params->pBuffers)
    {
        for (i = 0; i < params->cBuffers; i++)
            if (params->pBuffers[i].BufferType != NCRYPTBUFFER_ECC_CURVE_NAME)
                FIXME("unsupported parameter %lu\n", params->pBuffers[i].BufferType);
    }
    if (flags == NCRYPT_SILENT_FLAG)
    {
        FIXME("Silent flag not implemented\n");
    }
    else if (flags)
    {
        WARN("Invalid flags %#lx\n", flags);
        return NTE_BAD_FLAGS;
    }
    if (!header || datasize < sizeof(*header))
    {
        WARN("Blob of %lu bytes is too small\n", datasize);
        return NTE_INVALID_PARAMETER;
    }

    switch (header->Magic)
    {
    case BCRYPT_RSAFULLPRIVATE_MAGIC:
    case BCRYPT_RSAPRIVATE_MAGIC:
    case BCRYPT_RSAPUBLIC_MAGIC:
    {
        BCRYPT_RSAKEY_BLOB *rsablob = (BCRYPT_RSAKEY_BLOB *)data;
        NTSTATUS status;

        if (!(key = create_key_object(RSA, provider))) return NTE_NO_MEMORY;
        status = BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, NULL, type, &key->handle, data, datasize, 0);
        if (status != STATUS_SUCCESS)
        {
            WARN("Error importing key pair %#lx\n", status);
            free_object(&key->obj);
            return map_ntstatus(status);
        }
        if ((ret = set_key_length(key, rsablob->BitLength))) return ret;
        break;
    }
    case BCRYPT_ECDSA_PUBLIC_P256_MAGIC:
    case BCRYPT_ECDSA_PRIVATE_P256_MAGIC:
    case BCRYPT_ECDSA_PUBLIC_P384_MAGIC:
    case BCRYPT_ECDSA_PRIVATE_P384_MAGIC:
    case BCRYPT_ECDSA_PUBLIC_P521_MAGIC:
    case BCRYPT_ECDSA_PRIVATE_P521_MAGIC:
    {
        /* Windows ignores the parameters for a blob that names its curve in the magic. */
        BOOL private = header->Magic == BCRYPT_ECDSA_PRIVATE_P256_MAGIC ||
                       header->Magic == BCRYPT_ECDSA_PRIVATE_P384_MAGIC ||
                       header->Magic == BCRYPT_ECDSA_PRIVATE_P521_MAGIC;

        for (i = 0; i < ARRAY_SIZE(ecdsa_curves); i++)
            if (header->Magic == ecdsa_curves[i].public_magic || header->Magic == ecdsa_curves[i].private_magic)
                break;
        if ((ret = check_named_curve_blob_type(type, private)))
        {
            WARN("Blob type %s does not fit magic %#lx\n", wine_dbgstr_w(type), header->Magic);
            return ret;
        }
        if ((ret = import_ecdsa_key(provider, ecdsa_curves[i].algid, ecdsa_curves[i].alg, private, NULL,
                                    ecdsa_curves[i].bitlen, data, datasize, &key))) return ret;
        break;
    }
    case BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC:
    case BCRYPT_ECDSA_PRIVATE_GENERIC_MAGIC:
    {
        BOOL private = header->Magic == BCRYPT_ECDSA_PRIVATE_GENERIC_MAGIC;
        DWORD public_size, size = datasize, bitlen;
        BCRYPT_ECCKEY_BLOB *copy;
        unsigned int curve;

        if (!type) return NTE_INVALID_PARAMETER;
        if (is_rsa_blob_type(type)) return NTE_BAD_DATA;
        if ((ret = check_generic_curve_params(params, &curve)))
        {
            WARN("Unsupported curve parameters for a generic ECDSA blob\n");
            return ret;
        }
        /* Windows imports a generic private blob as a public one under BCRYPT_ECCPUBLIC_BLOB. Whether it keeps
         * the private part is not known; this keeps only the public part. */
        if (!wcscmp(type, BCRYPT_ECCPUBLIC_BLOB)) private = FALSE;
        else if (!private || wcscmp(type, BCRYPT_ECCPRIVATE_BLOB))
        {
            WARN("Blob type %s does not fit magic %#lx\n", wine_dbgstr_w(type), header->Magic);
            return NTE_NOT_SUPPORTED;
        }
        if (datasize < sizeof(*copy) || ((BCRYPT_ECCKEY_BLOB *)data)->cbKey != ecdsa_curves[curve].key_size)
            return NTE_NOT_SUPPORTED;
        public_size = sizeof(*copy) + 2 * ecdsa_curves[curve].key_size;
        if (!private && size > public_size) size = public_size;
        if (!(copy = malloc(size))) return NTE_NO_MEMORY;
        memcpy(copy, data, size);
        copy->dwMagic = private ? ecdsa_curves[curve].private_magic : ecdsa_curves[curve].public_magic;
        /* Windows reports the bit length of X as the length of a key from a generic private blob. */
        bitlen = ecdsa_curves[curve].bitlen;
        if (private && size >= sizeof(*copy) + ecdsa_curves[curve].key_size)
            bitlen = bit_length((BYTE *)(copy + 1), ecdsa_curves[curve].key_size);
        ret = import_ecdsa_key(provider, ecdsa_curves[curve].algid, ecdsa_curves[curve].alg, private,
                               ecdsa_curves[curve].curve_property, bitlen, (BYTE *)copy, size, &key);
        free(copy);
        if (ret) return ret;
        break;
    }
    default:
        FIXME("Unhandled key magic %#lx\n", header->Magic);
        return NTE_INVALID_PARAMETER;
    }

    *handle = (NCRYPT_KEY_HANDLE)key;
    return ERROR_SUCCESS;
}

SECURITY_STATUS WINAPI NCryptExportKey(NCRYPT_KEY_HANDLE handle, NCRYPT_KEY_HANDLE encrypt_key, const WCHAR *type,
                                       NCryptBufferDesc *params, BYTE *output, DWORD output_len, DWORD *ret_len,
                                       DWORD flags)
{
    struct key *key = (struct key *)handle;

    TRACE("(%#Ix, %#Ix, %s, %p, %p, %lu, %p, %#lx)\n", handle, encrypt_key, wine_dbgstr_w(type), params, output,
          output_len, ret_len, flags);

    if (encrypt_key)
    {
        FIXME("Key blob encryption not implemented\n");
        return NTE_NOT_SUPPORTED;
    }
    if (params)
    {
        FIXME("Parameter information not implemented\n");
        return NTE_NOT_SUPPORTED;
    }
    if (flags == NCRYPT_SILENT_FLAG)
    {
        FIXME("Silent flag not implemented\n");
    }

    return map_ntstatus(BCryptExportKey(key->handle, NULL, type, output, output_len, ret_len, 0));
}

SECURITY_STATUS WINAPI NCryptIsAlgSupported(NCRYPT_PROV_HANDLE provider, const WCHAR *algid, DWORD flags)
{
    static const ULONG supported = BCRYPT_CIPHER_OPERATION |\
                                   BCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION |\
                                   BCRYPT_SIGNATURE_OPERATION |\
                                   BCRYPT_SECRET_AGREEMENT_OPERATION;
    BCRYPT_ALGORITHM_IDENTIFIER *list;
    ULONG i, count;
    NTSTATUS status;

    TRACE("(%#Ix, %s, %#lx)\n", provider, wine_dbgstr_w(algid), flags);

    if (!provider) return NTE_INVALID_HANDLE;
    if (!algid) return HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER);
    if (flags == NCRYPT_SILENT_FLAG)
    {
        FIXME("Silent flag not implemented\n");
    }
    else if (flags)
    {
        WARN("Invalid flags %#lx\n", flags);
        return NTE_BAD_FLAGS;
    }
    if (!lstrcmpiW(BCRYPT_RSA_SIGN_ALGORITHM, algid)) return NTE_NOT_SUPPORTED;

    status = BCryptEnumAlgorithms(supported, &count, &list, 0);
    if (status != STATUS_SUCCESS)
    {
        ERR("Error retrieving algorithm list %#lx\n", status);
        return map_ntstatus(status);
    }

    status = STATUS_NOT_SUPPORTED;
    for (i = 0; i < count; i++)
    {
        if (!lstrcmpiW(list[i].pszName, algid))
        {
            status = STATUS_SUCCESS;
            break;
        }
    }

    BCryptFreeBuffer(list);
    return map_ntstatus(status);
}

BOOL WINAPI NCryptIsKeyHandle(NCRYPT_KEY_HANDLE hKey)
{
    FIXME("(%#Ix): stub\n", hKey);
    return FALSE;
}

SECURITY_STATUS WINAPI NCryptOpenKey(NCRYPT_PROV_HANDLE provider, NCRYPT_KEY_HANDLE *key,
                                     const WCHAR *name, DWORD keyspec, DWORD flags)
{
    FIXME("(%#Ix, %p, %s, %#lx, %#lx): stub\n", provider, key, wine_dbgstr_w(name), keyspec, flags);
    return NTE_NOT_SUPPORTED;
}

SECURITY_STATUS WINAPI NCryptOpenStorageProvider(NCRYPT_PROV_HANDLE *handle, const WCHAR *name, DWORD flags)
{
    struct provider *provider;

    FIXME("(%p, %s, %#lx): stub\n", handle, wine_dbgstr_w(name), flags);

    if (!(provider = allocate_provider()))
    {
        ERR("Error allocating memory.\n");
        return NTE_NO_MEMORY;
    }
    *handle = (NCRYPT_PROV_HANDLE)provider;
    return ERROR_SUCCESS;
}

SECURITY_STATUS WINAPI NCryptSetProperty(NCRYPT_HANDLE handle, const WCHAR *name, BYTE *input, DWORD insize, DWORD flags)
{
    struct object *object = (struct object *)handle;

    TRACE("(%#Ix, %s, %p, %lu, %#lx)\n", handle, wine_dbgstr_w(name), input, insize, flags);
    if (flags) FIXME("flags %#lx not supported\n", flags);

    if (!object) return NTE_INVALID_HANDLE;
    if (!wcscmp(name, NCRYPT_PROVIDER_HANDLE_PROPERTY)) return NTE_NOT_SUPPORTED;
    return set_object_property(object, name, input, insize);
}

SECURITY_STATUS WINAPI NCryptSignHash(NCRYPT_KEY_HANDLE handle, void *padding, BYTE *value, DWORD value_len,
                                      BYTE *sig, DWORD sig_len, DWORD *ret_len, DWORD flags)
{
    struct key *key = (struct key *)handle;

    TRACE("(%#Ix, %p, %p, %lu, %p, %lu, %#lx)\n", handle, padding, value, value_len, sig, sig_len, flags);
    if (flags & NCRYPT_SILENT_FLAG) FIXME("Silent flag not implemented\n");

    if (!key || key->obj.type != KEY) return NTE_INVALID_HANDLE;

    return map_ntstatus(BCryptSignHash(key->handle, padding, value, value_len, sig, sig_len, ret_len,
                                       flags & ~NCRYPT_SILENT_FLAG));
}

SECURITY_STATUS WINAPI NCryptVerifySignature(NCRYPT_KEY_HANDLE handle, void *padding, BYTE *hash, DWORD hash_size,
                                             BYTE *signature, DWORD signature_size, DWORD flags)
{
    struct key *key = (struct key *)handle;

    TRACE("(%#Ix, %p, %p, %lu, %p, %lu, %#lx)\n", handle, padding, hash, hash_size, signature,
          signature_size, flags);

    if (!hash_size || !signature_size) return NTE_INVALID_PARAMETER;
    if (!hash || !signature) return HRESULT_FROM_WIN32(RPC_X_NULL_REF_POINTER);
    if (!handle || key->obj.type != KEY) return NTE_INVALID_HANDLE;

    if (key->algid < RSA)
    {
        FIXME("Symmetric keys not supported.\n");
        return NTE_NOT_SUPPORTED;
    }

    return map_ntstatus(BCryptVerifySignature(key->handle, padding, hash, hash_size, signature, signature_size, flags));
}
