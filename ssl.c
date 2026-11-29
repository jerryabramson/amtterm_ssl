/*
 *  SSL helper functions.
 *
 *  Copyright (C) 2014 Andreas Steinmetz <ast@domdv.de>
 *
 *  SSL Client Certificates and logging improovements:
 *    Copyright (C) 2019-2026 Jerold Abramson <jerry@jabramson.com>
 *
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License along
 *  with this program; if not, write to the Free Software Foundation, Inc.,
 *  51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */

#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#if defined(USE_OPENSSL)
#include <openssl/ssl.h>
#include <openssl/err.h>
#endif

#include "ssl.h"

int ssl_verbose;
int ssl_untrusted;

#define APPNAME "amtterm:ssl"

struct ctx
{
	int fd;
#if defined(USE_OPENSSL)
	SSL *ssl;
	SSL_CTX *ctx;
#endif
};

/**
 * Allocate a zeroed TLS context bound to an already-connected socket fd.
 *
 * @param fd connected socket file descriptor
 * @return new context, or NULL on allocation failure
 */
static struct ctx *newctx(int fd)
{
	struct ctx *ctx;

	if(!(ctx=malloc(sizeof(struct ctx))))
	{
		perror("malloc");
		return NULL;
	}

	memset(ctx,0,sizeof(struct ctx));

	ctx->fd=fd;

	return ctx;
}

#if defined(USE_OPENSSL)

// Source - https://stackoverflow.com/a/42277544

// Posted by jww, modified by community. See post 'Timeline' for change history

// Retrieved 2026-06-28, License - CC BY-SA 3.0



/**
 * OpenSSL pre-verify hook for server certificates. Deliberately lenient for
 * AMT appliances, which commonly ship self-signed or expired certs:
 * expired certificates are always accepted, and when -N was used
 * (ssl_untrusted) untrusted/unknown-issuer errors are accepted too;
 * anything else keeps OpenSSL's verdict. Known error codes are named on
 * stderr when verbose.
 *
 * @param preverify OpenSSL's current verdict (1 = accept so far)
 * @param x509_ctx  store context carrying the verification error code
 * @return 1 to accept the certificate, otherwise the original verdict
 */
static int verify_callback(int preverify, X509_STORE_CTX* x509_ctx)
{
    /* For error codes, see http://www.openssl.org/docs/apps/verify.html  */
    //if (ssl_verbose) printf("%s: verify_callback, preverify= %d\n", APPNAME, preverify);
    int err = X509_STORE_CTX_get_error(x509_ctx);
    char *errStr = "";
    if(preverify == 0)
    {
        if(err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY)
            errStr = "Error = X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY";
        else if(err == X509_V_ERR_CERT_UNTRUSTED)
            errStr =  "Error = X509_V_ERR_CERT_UNTRUSTED";
        else if(err == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN)
            errStr = "Error = X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN";
        else if(err == X509_V_ERR_CERT_NOT_YET_VALID)
            errStr = "Error = X509_V_ERR_CERT_NOT_YET_VALID";
        else if(err == X509_V_ERR_CERT_HAS_EXPIRED)
            errStr = "Error = X509_V_ERR_CERT_HAS_EXPIRED";
        else if(err == X509_V_OK)
            errStr = "Error = X509_V_OK";
        else
            fprintf(stderr, "%s: Unknown Error = %d\n", APPNAME, err);
    }

    if (err == X509_V_OK) // || err == X509_V_ERR_CERT_HAS_EXPIRED)
        return 1;
    if (ssl_verbose && (strlen(errStr) > 0)) printf(APPNAME ": %s\n", errStr);
    if (err == X509_V_ERR_CERT_HAS_EXPIRED) {
        fprintf(stderr, "%s: preverify=%d, %s\n", APPNAME, preverify, "Ingoring expired certificate!");
        return 1;
    }
    if (ssl_untrusted) {
        fprintf(stderr, "%s: %s\n", APPNAME, "Ingoring untrusted certificate");
        return 1;
    }
    return preverify;
}


/**
 * Bring up TLS on a connected socket, or return a bare (plaintext) context
 * when neither a CA file nor untrusted mode is requested.
 *
 * Sets a TLS 1.2 minimum, installs the lenient verify_callback, optionally
 * enables unsafe legacy renegotiation, loads the CA trust source ("ABC"
 * sentinel = system trust store, otherwise a PEM file), and optionally loads
 * a PEM client certificate/key pair for mutual TLS (passphrase via the
 * default passwd callback userdata). The handshake is retried up to 100
 * times at 10 ms intervals for WANT_READ/WANT_WRITE since the fd is
 * non-blocking.
 *
 * @param fd         connected socket fd
 * @param untrusted  nonzero to allow insecure server connections (-N)
 * @param cacert     PEM CA file, "ABC" for the system trust store (-A/-C),
 *                   or NULL
 * @param client_cert PEM client certificate for mutual TLS, or NULL
 * @param client_key  PEM client private key, or NULL
 * @param passphrase passphrase for client_key ("" = unencrypted prompted earlier)
 * @return established context, or NULL on failure
 */
struct ctx *sslinit(int fd, int untrusted, char *cacert, char *client_cert, char *client_key, char *passphrase)
{
	int r;
	int c=0;
	struct ctx *ctx;

	if(!(ctx=newctx(fd)))return NULL;
	if(!cacert && (untrusted != 1)) return ctx;

	SSL_load_error_strings();
	SSL_library_init();

	if(!(ctx->ctx=SSL_CTX_new(SSLv23_client_method())))
	{
		ERR_print_errors_fp(stderr);
		goto err1;
	}

    /*
     * TLSv1.1 or earlier are deprecated by IETF and are generally to be
     * avoided if possible. We require a minimum TLS version of TLSv1.2.
     */
    if (!SSL_CTX_set_min_proto_version(ctx->ctx, TLS1_2_VERSION)) {
        printf("Failed to set the minimum TLS protocol version\n");
        goto err2;
    }

    if (strlen(passphrase) > 0) {
        if (ssl_verbose) printf(APPNAME ": Setting private key passphrase data\n");
        SSL_CTX_set_default_passwd_cb_userdata(ctx->ctx, passphrase);
    }

    if (untrusted != 1) {
        if (!strncmp(cacert, "ABC", 3)) {
            if (ssl_verbose) printf(APPNAME ": Using System Trust Store.\n");
            if (!SSL_CTX_set_default_verify_paths(ctx->ctx)) {
                ERR_print_errors_fp(stderr);
                goto err2;
            }
        } else  if (cacert != NULL && (untrusted != 1)) {
            if (ssl_verbose) printf(APPNAME ": Using Certificate Authority: '%s'\n", cacert);
            if(!SSL_CTX_load_verify_locations(ctx->ctx,cacert,NULL)) {
                ERR_print_errors_fp(stderr);
                goto err2;
            }
        }
    }

	SSL_CTX_set_verify_depth(ctx->ctx,5);
    if (untrusted && ssl_verbose) printf(APPNAME ": Allowing insecure server connections\n");
    SSL_CTX_set_verify(ctx->ctx,SSL_VERIFY_PEER,verify_callback);


    if (ssl_verbose) printf(APPNAME ": Enable legacy_renegotiation\n");
    if (!SSL_CTX_set_options(ctx->ctx, SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION)) {
            ERR_print_errors_fp(stderr);
            goto err2;
    }

    if (client_cert != NULL) {
        if (ssl_verbose) printf(APPNAME ": Loading client certificate: '%s'\n", client_cert);
        if (!SSL_CTX_use_certificate_file(ctx->ctx, client_cert, SSL_FILETYPE_PEM)) {
            perror("ERROR: Client certificate error!");
            fprintf(stderr, "Looking for certificate in '%s'\'\n", client_cert);
        }
    }
    if (client_key != NULL) {
        if (ssl_verbose) printf(APPNAME ": Loading client key: '%s'\n", client_key);
        if (!SSL_CTX_use_PrivateKey_file(ctx->ctx, client_key, SSL_FILETYPE_PEM)) {
            perror("ERROR: no private key found!");
        }
    }

	if(!(ctx->ssl=SSL_new(ctx->ctx))) {
            ERR_print_errors_fp(stderr);
            goto err2;
	}

	if(!SSL_set_fd(ctx->ssl,ctx->fd)) {
            ERR_print_errors_fp(stderr);
            goto err3;
	}


  repeat:	if((r=SSL_connect(ctx->ssl))!=1)
	{
            switch(SSL_get_error(ctx->ssl,r)) {
                case SSL_ERROR_WANT_READ:
                case SSL_ERROR_WANT_WRITE:
                    if(++c<100) {
                        usleep(10000);
                        goto repeat;
                    }
            }
            ERR_print_errors_fp(stderr);
            goto err3;
	}

	return ctx;

  err3:	SSL_free(ctx->ssl);
  err2:	SSL_CTX_free(ctx->ctx);
  err1:	free(ctx);
	return NULL;
}

/**
 * Shut down and free a TLS context (no-op on the SSL part for a plaintext
 * context), then free the context itself.
 *
 * @param ctx context from sslinit(); invalid afterwards
 */
void sslexit(struct ctx *ctx)
{
	if(ctx->ssl)
	{
		SSL_shutdown(ctx->ssl);
		SSL_free(ctx->ssl);
		SSL_CTX_free(ctx->ctx);
	}
	free(ctx);
}

/**
 * Check whether decrypted bytes are already buffered inside OpenSSL, i.e.
 * whether a read would succeed without waiting on the socket.
 *
 * @param ctx context from sslinit()
 * @return number of buffered bytes, 0 for plaintext contexts
 */
int sslready(struct ctx *ctx)
{
	if(ctx->ssl)return SSL_pending(ctx->ssl);
	else return 0;
}

/**
 * Read up to count decrypted bytes from a TLS connection, retrying up to
 * 100 times (10 ms apart) on WANT_READ/WANT_WRITE since the fd is
 * non-blocking. Falls through to plain read() for plaintext contexts.
 *
 * @param ctx   context from sslinit()
 * @param buf   destination buffer
 * @param count maximum bytes to read
 * @return bytes read, 0 on clean TLS close, or -1 on error
 */
ssize_t sslread(struct ctx *ctx,void *buf,size_t count)
{
	int l;
	int c=0;

	if(!ctx->ssl)return read(ctx->fd,buf,count);
	if(!count)return 0;

  repeat:	if((l=SSL_read(ctx->ssl,buf,count))>0)return l;

	switch(SSL_get_error(ctx->ssl,l))
	{
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_WRITE:
            if(++c<100)
            {
                usleep(10000);
                goto repeat;
            }
            break;
        case SSL_ERROR_WANT_X509_LOOKUP:
            return -1;
        case SSL_ERROR_ZERO_RETURN:
            return 0;
        case SSL_ERROR_SSL:
            ERR_print_errors_fp(stderr);
	}

	return -1;
}

/**
 * Write bytes to a TLS connection, retrying up to 100 times (10 ms apart)
 * on WANT_READ/WANT_WRITE since the fd is non-blocking. Falls through to
 * plain write() for plaintext contexts.
 *
 * @param ctx   context from sslinit()
 * @param buf   bytes to send
 * @param count number of bytes to send
 * @return bytes written, 0 if the peer shut down, or -1 on error
 */
ssize_t sslwrite(struct ctx *ctx,const void *buf,size_t count)
{
	int l;
	int c=0;

	if(!ctx->ssl)return write(ctx->fd,buf,count);
	if(!count)return 0;

  repeat:	if((l=SSL_write(ctx->ssl,buf,count))>0)return l;

	switch(SSL_get_error(ctx->ssl,l))
	{
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_WRITE:
            if(++c<100)
            {
                usleep(10000);
                goto repeat;
            }
            break;
        case SSL_ERROR_WANT_X509_LOOKUP:
            return -1;
        case SSL_ERROR_ZERO_RETURN:
            return 0;
        case SSL_ERROR_SSL:
            ERR_print_errors_fp(stderr);
	}

	return -1;
}

#else

/**
 * No-TLS build (HAVE_OPENSSL=no): TLS options are ignored and a bare
 * plaintext context is returned; all I/O goes straight to read()/write().
 *
 * @param fd         connected socket fd
 * @param untrusted  ignored
 * @param cacert     ignored
 * @param client_cert ignored
 * @param client_key ignored
 * @param passphrase ignored
 * @return plaintext context, or NULL on allocation failure
 */
struct ctx *sslinit(int fd, int untrusted, char *cacert, char *client_cert, char *client_key, char *passphrase)
{
	(void)untrusted;
	(void)cacert;
	(void)client_cert;
	(void)client_key;
	(void)passphrase;
	return newctx(fd);
}

/**
 * Free a plaintext context (no-TLS build).
 *
 * @param ctx context from sslinit(); invalid afterwards
 */
void sslexit(struct ctx *ctx)
{
	free(ctx);
}

/**
 * No bytes are ever pre-buffered without TLS (no-TLS build).
 *
 * @param ctx context from sslinit()
 * @return always 0
 */
int sslready(struct ctx *ctx)
{
	return 0;
}

/**
 * Plain socket read (no-TLS build).
 *
 * @param ctx   context from sslinit()
 * @param buf   destination buffer
 * @param count maximum bytes to read
 * @return bytes read, 0 at EOF, or -1 on error
 */
ssize_t sslread(struct ctx *ctx,void *buf,size_t count)
{
	return read(ctx->fd,buf,count);
}

/**
 * Plain socket write (no-TLS build).
 *
 * @param ctx   context from sslinit()
 * @param buf   bytes to send
 * @param count number of bytes to send
 * @return bytes written, or -1 on error
 */
ssize_t sslwrite(struct ctx *ctx,const void *buf,size_t count)
{
	return write(ctx->fd,buf,count);
}

#endif
