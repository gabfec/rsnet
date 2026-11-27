# The component scion_quic: the QUIC library of scion/scion_quic.h. In rsnet it is part of the Rust library of the
# component scion, which is built with the feature quic if CONFIG_CSNET_QUIC is set (see Kconfig).
idf_component_register(REQUIRES scion)
