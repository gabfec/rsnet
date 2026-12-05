// Copyright 2026 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// rsnet: the fixture of csnet builds the topology with the internal structures of csnet. This one only uses the public
// API: the topology (local AS 1-ff00:0:110, a border router at 127.0.0.1:30042) is read from a file.

#include <arpa/inet.h>
#include <cmocka.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "scion/scion.h"
#include "scion/scion_topology.h"
#include "socket_fixture.h"

// The tests only use loopback sockets in the local AS. A path within the local AS is empty, so it is created without a
// control service and packets go straight to the destination address.

int setup_fixture(void **state)
{
	struct socket_fixture *fixture = calloc(1, sizeof(*fixture));
	*state = fixture;

	assert_int_equal(scion_topology_from_file(&fixture->topology, TEST_FIXTURE_TOPOLOGY), 0);
	assert_int_equal(scion_network(&fixture->network, fixture->topology), 0);
	return 0;
}

int teardown_fixture(void **state)
{
	struct socket_fixture *fixture = *state;
	for (size_t i = 0; i < fixture->num_sockets; i++) {
		scion_close(fixture->sockets[i]);
	}
	scion_network_free(fixture->network);
	scion_topology_free(fixture->topology);
	free(fixture);
	return 0;
}

struct scion_socket *open_socket(struct socket_fixture *fixture, int type, enum scion_proto protocol)
{
	struct scion_socket *sock;
	assert_int_equal(scion_socket(&sock, SCION_AF_INET, type, protocol, fixture->network), 0);
	assert_true(fixture->num_sockets < FIXTURE_MAX_SOCKETS);
	fixture->sockets[fixture->num_sockets++] = sock;
	return sock;
}

struct sockaddr_in loopback_addr(uint16_t port)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port) };
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return addr;
}

// Binds the socket to an ephemeral loopback port.
void bind_loopback(struct scion_socket *sock)
{
	struct sockaddr_in addr = loopback_addr(0);
	assert_int_equal(scion_bind(sock, (struct sockaddr *)&addr, sizeof(addr)), 0);
}

// Returns the address a bound socket is bound to.
struct sockaddr_in bound_address(struct scion_socket *sock)
{
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	assert_int_equal(scion_getsockname(sock, (struct sockaddr *)&addr, &len, NULL), 0);
	return addr;
}

void set_receive_timeout(struct scion_socket *sock, long milliseconds)
{
	struct timeval timeout = { .tv_sec = milliseconds / 1000, .tv_usec = (milliseconds % 1000) * 1000 };
	assert_int_equal(scion_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), 0);
}

scion_ia local_ia_of(struct socket_fixture *fixture)
{
	return scion_topology_get_local_ia(fixture->topology);
}

void wait_for_kernel_timestamping(void)
{
	(void)usleep(50 * 1000);
}
