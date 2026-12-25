add_executable(field_engine_tests
    test_field_engine.cpp
)

target_link_libraries(field_engine_tests PRIVATE field_engine)

add_test(NAME field_engine_unit_and_property_tests COMMAND field_engine_tests)
