add_library(field_engine STATIC
    crypto_crc.cpp
    field_slab.cpp
    storage_backend.cpp
    state_field.cpp
    permit_field.cpp
    sink_interface.cpp
    sync_protocol.cpp
)

target_link_libraries(field_engine PUBLIC field_engine_api)
