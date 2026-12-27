add_executable(field_engine_node
    field_engine_node.cpp
)

target_link_libraries(field_engine_node PRIVATE field_engine)

add_executable(field_engine_bench
    bench_field_engine.cpp
)

target_link_libraries(field_engine_bench PRIVATE field_engine)
