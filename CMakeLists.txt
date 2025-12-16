cmake_minimum_required(VERSION 3.15)

project(snmp_reader)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Поиск pkg-config
find_package(PkgConfig REQUIRED)

# Поиск Net-SNMP через pkg-config
pkg_check_modules(NETSNMP REQUIRED netsnmp)

# Добавляем исполняемый файл
add_executable(snmp_reader
    main.cpp)

# Подключаем библиотеки
target_include_directories(snmp_reader PRIVATE ${NETSNMP_INCLUDE_DIRS})
target_link_libraries(snmp_reader ${NETSNMP_LIBRARIES})

# Добавляем флаги компиляции
target_compile_options(snmp_reader PRIVATE ${NETSNMP_CFLAGS_OTHER})

# Настройка свойств цели
set_target_properties(snmp_reader PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED YES
)