/*
 *  SSL helper interface (TLS transport for the redirection protocol).
 *
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *
 *  Copyright (C) 2014 Andreas Steinmetz <ast@domdv.de>
 *
 *  SSL Client Certificates and logging improvements:
 *    Copyright (C) 2019-2026 Jerold Abramson <jerry@jabramson.com>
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

struct ctx;

extern int ssl_verbose;
extern int ssl_untrusted;

extern struct ctx *sslinit(int fd, int untrusted, char *cacert, char *client_cert, char *client_key, char *passphrase);
extern void sslexit(struct ctx *ctx);
extern int sslready(struct ctx *ctx);
extern ssize_t sslread(struct ctx *ctx,void *buf,size_t count);
extern ssize_t sslwrite(struct ctx *ctx,const void *buf,size_t count);

