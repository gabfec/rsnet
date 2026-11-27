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

// rsnet: runs the QUIC tests of csnet against the Rust implementation of scion_quic. The server of the tests is the
// one of csnet, with ngtcp2 and picotls.

#include <stdlib.h>

#include "test_quic.h"

int main(void)
{
	return run_quic_tests() == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
