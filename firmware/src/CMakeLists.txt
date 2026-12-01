# Used only by [env:esp32dev_secure]. ESP-IDF ignores build_src_filter, so list the sources here:
# only the main firmware (selftest/bench/host_vectors have their own setup()/main()).
idf_component_register(SRCS "main.cpp" INCLUDE_DIRS ".")
