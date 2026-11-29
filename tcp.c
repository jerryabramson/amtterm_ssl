/*
 *  TCP helper functions.
 *
 *  Copyright (C) 2007 Gerd Hoffmann <kraxel@redhat.com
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

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

#include "tcp.h"

#define APPNAME "amtterm:tcp"


int tcp_verbose;

/* ------------------------------------------------------------------ */

/**
 * Return a short label for an address family, for diagnostics only.
 *
 * @param family PF_INET, PF_INET6, PF_UNIX or other
 * @return static string "ipv6", "ipv4", "unix", or "????"
 */
static char *strfamily(int family)
{
    switch (family) {
        case PF_INET6: return "ipv6";
        case PF_INET:  return "ipv4";
        case PF_UNIX:  return "unix";
    }
    return "????";
}

/**
 * Resolve host:serv (AI_CANONNAME) and connect a TCP socket, optionally
 * binding the local end to addr:port first. On success the socket is
 * switched to O_NONBLOCK, which is what redir.c's select() loop expects.
 * Note it returns on the first connect attempt that fails outright rather
 * than trying further addresses.
 *
 * @param ai    addrinfo hints (socktype/family); ai_flags is overwritten
 * @param addr  local bind address, or NULL for any
 * @param port  local bind port, or NULL for ephemeral
 * @param host  peer hostname or address string
 * @param serv  peer service name or port string
 * @return connected nonblocking socket fd, or -1 on failure
 */
int tcp_connect(struct addrinfo *ai,
                char *addr, char *port,
                char *host, char *serv)
{
    struct addrinfo *res,*e;
    struct addrinfo *lres, ask;
    char uaddr[INET6_ADDRSTRLEN+1];
    char uport[33];
    char uhost[INET6_ADDRSTRLEN+1];
    char userv[33];
    int sock,rc,opt=1;

    /* lookup peer */
    ai->ai_flags = AI_CANONNAME;
    if (0 != (rc = getaddrinfo(host, serv, ai, &res))) {
        fprintf(stderr, APPNAME ": getaddrinfo (peer): %s [%s]\n", gai_strerror(rc), host);
        return -1;
    }
    for (e = res; e != NULL; e = e->ai_next) {
        if (0 != getnameinfo((struct sockaddr*)e->ai_addr,e->ai_addrlen,
                             uhost,INET6_ADDRSTRLEN,userv,32,
                             NI_NUMERICHOST | NI_NUMERICSERV)) {
            fprintf(stderr, APPNAME ": getnameinfo (peer): oops\n");
            return -1;
        }
        if (-1 == (sock = socket(e->ai_family, e->ai_socktype,
                                 e->ai_protocol))) {
            fprintf(stderr, APPNAME ": socket (%s): %s\n",
                    strfamily(e->ai_family),strerror(errno));
            return -1;
        }
        setsockopt(sock,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof(opt));
        if (NULL != addr || NULL != port) {
            /* bind local port */
            memset(&ask,0,sizeof(ask));
            ask.ai_flags    = AI_PASSIVE;
            ask.ai_family   = e->ai_family;
            ask.ai_socktype = e->ai_socktype;
            if (0 != (rc = getaddrinfo(addr, port, &ask, &lres))) {
                fprintf(stderr, APPNAME ": getaddrinfo (local): %s\n",
                        gai_strerror(rc));
                return -1;
            }
            if (0 != getnameinfo((struct sockaddr*)lres->ai_addr,
                                 lres->ai_addrlen,
                                 uaddr,INET6_ADDRSTRLEN,uport,32,
                                 NI_NUMERICHOST | NI_NUMERICSERV)) {
                fprintf(stderr, APPNAME ": getnameinfo (local): oops\n");
                return -1;
            }
            if (-1 == bind(sock, lres->ai_addr, lres->ai_addrlen)) {
                if (tcp_verbose)
                    fprintf(stderr, APPNAME ": %s [%s] %s bind: %s\n",
                            strfamily(lres->ai_family),uaddr,uport,
                            strerror(errno));
                continue;
            }
        }
        /* connect to peer */
        if (-1 == connect(sock,e->ai_addr,e->ai_addrlen)) {
            fprintf(stderr, APPNAME ": %s %s [%s] %s connect: %s\n",
                    strfamily(e->ai_family),e->ai_canonname,uhost,userv,
                    strerror(errno));
            close(sock);
            return -1;
        }
        if (tcp_verbose)
            fprintf(stderr, APPNAME ": %s %s [%s] %s open\n",
                    strfamily(e->ai_family),e->ai_canonname,uhost,userv);
        fcntl(sock,F_SETFL,O_NONBLOCK);
        return sock;
    }
    return -1;
}

/**
 * Create a listening TCP socket on addr:port (AI_PASSIVE lookup,
 * SO_REUSEADDR, backlog 1) and set it non-blocking. Unused by amtterm
 * itself; kept from upstream for server-side tools.
 *
 * @param ai    addrinfo hints; ai_flags is overwritten
 * @param addr  local address to bind, or NULL for any
 * @param port  service name or port string
 * @return listening socket fd, or -1 if no address could be bound
 */
int tcp_listen(struct addrinfo *ai, char *addr, char *port)
{
    struct addrinfo *res,*e;
    char uaddr[INET6_ADDRSTRLEN+1];
    char uport[33];
    int slisten,rc,opt=1;

    /* lookup */
    ai->ai_flags = AI_PASSIVE;
    if (0 != (rc = getaddrinfo(addr, port, ai, &res))) {
        if (tcp_verbose)
            fprintf(stderr, APPNAME ": getaddrinfo: %s [%s]\n", gai_strerror(rc), addr);
    }

    /* create socket + bind */
    for (e = res; e != NULL; e = e->ai_next) {
        getnameinfo((struct sockaddr*)e->ai_addr,e->ai_addrlen,
                    uaddr,INET6_ADDRSTRLEN,uport,32,
                    NI_NUMERICHOST | NI_NUMERICSERV);
        if (-1 == (slisten = socket(e->ai_family, e->ai_socktype,
                                    e->ai_protocol))) {
            if (tcp_verbose)
                fprintf(stderr, APPNAME ": socket (%s): %s\n",
                        strfamily(e->ai_family),strerror(errno));
            continue;
        }
        opt = 1;
        setsockopt(slisten,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof(opt));
        if (-1 == bind(slisten, e->ai_addr, e->ai_addrlen)) {
            if (tcp_verbose)
                fprintf(stderr, APPNAME ": %s [%s] %s bind: %s\n",
                        strfamily(e->ai_family),uaddr,uport,
                        strerror(errno));
            continue;
        }
        listen(slisten,1);
        break;
    }
    if (NULL == e)
        return -1;

    /* wait for a incoming connection */
    if (tcp_verbose)
        fprintf(stderr, APPNAME ": listen on %s [%s] %s ...\n",
                strfamily(e->ai_family),uaddr,uport);
    fcntl(slisten,F_SETFL,O_NONBLOCK);
    return slisten;
}
