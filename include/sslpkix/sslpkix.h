#pragma once

#include "sslpkix/error.h"
#include "sslpkix/iosink.h"
#include "sslpkix/x509/cert.h"
#include "sslpkix/x509/cert_name.h"
#include "sslpkix/x509/cert_req.h"
#include "sslpkix/x509/cert_store.h"
#include "sslpkix/x509/digest.h"
#include "sslpkix/x509/key.h"
#include <openssl/obj_mac.h>

namespace sslpkix {

/**
 * @brief Initialize the SSLPKIX library.
 * @note You MUST call this function before using any other functions in the SSLPKIX library.
 * @note Calling it more than once is safe: only the first successful call has an effect.
 * @note There is no matching cleanup call. OpenSSL deinitialises itself at process exit.
 */
void initialize(void);

/**
 * @brief Check that OpenSSL's random generator is seeded.
 * @deprecated There is no need to call this. OpenSSL seeds its random generators itself, from
 *             the operating system, the first time they are used. This function only asks
 *             OpenSSL to do that now, and reports whether it succeeded.
 * @throws exception::RuntimeError if OpenSSL cannot seed its random generator. The reason holds
 *         OpenSSL's errors.
 */
[[deprecated("OpenSSL seeds its random generators itself, so there is no need to call seed_prng()")]]
void seed_prng(void);

/**
 * @brief Register a custom object (OID) with OpenSSL.
 * @param oid The OID of the custom object, in dotted numeric form, such as "1.2.3.4".
 * @param sn The short name of the custom object.
 * @param ln The long name of the custom object.
 * @param alias_nid The NID of an X.509v3 extension that OpenSSL already handles. If given,
 *        OpenSSL handles an extension with the new OID the way it handles that extension,
 *        so it can parse and print it. NID_undef, the default, adds no alias, which suits an
 *        OID used for anything other than an extension, such as a name attribute.
 * @return The NID of the registered custom object.
 * @throws exception::InvalidArgumentError if `oid`, `sn` or `ln` is null or empty, or if
 *         `alias_nid` is not NID_undef and not an extension OpenSSL handles. Nothing is
 *         registered then.
 * @throws exception::RuntimeError if OpenSSL cannot create the object, for example because
 *         the OID is malformed or a name is already registered, or cannot add the alias. The
 *         reason holds OpenSSL's errors. If adding the alias fails, the object stays
 *         registered, because OpenSSL cannot remove it.
 * @note OpenSSL's object table is global to the process. Register custom objects once, before
 *       other threads use OpenSSL.
 */
int add_custom_object(const char* oid, const char* sn, const char* ln, int alias_nid = NID_undef);

} // namespace sslpkix
