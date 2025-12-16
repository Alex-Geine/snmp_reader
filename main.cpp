#include <iostream>
#include <string>
#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <vector>

class SNMPClient {
private:
    std::string peer_ip;
    std::string community;
    int snmp_version;
    snmp_session session;
    snmp_session *ss;
    snmp_pdu *pdu;
    snmp_pdu *response;

public:
    SNMPClient(const std::string& ip, const std::string& comm = "public", int version = SNMP_VERSION_2c) 
        : peer_ip(ip), community(comm), snmp_version(version), ss(nullptr), pdu(nullptr), response(nullptr) {
        
        // Инициализация SNMP библиотеки
        init_snmp("snmpapp");
        SOCK_STARTUP;
    }

    ~SNMPClient() {
        cleanup();
        SOCK_CLEANUP;
    }

    bool getOID(const std::string& oid_str, std::string& result) {
        oid anOID[MAX_OID_LEN];
        size_t anOID_len = MAX_OID_LEN;
        
        // Парсинг OID строки
        if (!read_objid(oid_str.c_str(), anOID, &anOID_len)) {
            std::cerr << "Error: Invalid OID format: " << oid_str << std::endl;
            return false;
        }

        // Настройка сессии
        snmp_sess_init(&session);
        session.peername = const_cast<char*>(peer_ip.c_str());
        session.version = snmp_version;
        session.community = (u_char*)community.c_str();
        session.community_len = community.length();

        // Открытие сессии
        ss = snmp_open(&session);
        if (!ss) {
            std::cerr << "Error: Failed to open SNMP session" << std::endl;
            return false;
        }

        // Создание PDU (Protocol Data Unit) для GET запроса
        pdu = snmp_pdu_create(SNMP_MSG_GET);
        snmp_add_null_var(pdu, anOID, anOID_len);

        // Отправка запроса и получение ответа
        int status = snmp_synch_response(ss, pdu, &response);

        bool success = false;
        result.clear();

        if (status == STAT_SUCCESS && response->errstat == SNMP_ERR_NOERROR) {
            // Обработка успешного ответа
            variable_list *vars = response->variables;
            if (vars) {
                char buf[1024];
                snprint_value(buf, sizeof(buf), vars->name, vars->name_length, vars);
                result = buf;
                success = true;
            } else {
                std::cerr << "Error: No variables in response" << std::endl;
            }
        } else {
            if (status == STAT_SUCCESS) {
                std::cerr << "Error in packet: " << snmp_errstring(response->errstat) << std::endl;
            } else if (status == STAT_TIMEOUT) {
                std::cerr << "Error: Timeout" << std::endl;
            } else {
                std::cerr << "Error: SNMP request failed" << std::endl;
            }
        }

        // Очистка
        if (response) {
            snmp_free_pdu(response);
        }
        if (ss) {
            snmp_close(ss);
            ss = nullptr;
        }

        return success;
    }

    // Метод для получения нескольких OID за один запрос (GETBULK)
    bool getMultipleOIDs(const std::vector<std::string>& oids, std::vector<std::pair<std::string, std::string>>& results) {
        snmp_sess_init(&session);
        session.peername = const_cast<char*>(peer_ip.c_str());
        session.version = snmp_version;
        session.community = (u_char*)community.c_str();
        session.community_len = community.length();

        ss = snmp_open(&session);
        if (!ss) {
            std::cerr << "Error: Failed to open SNMP session" << std::endl;
            return false;
        }

        pdu = snmp_pdu_create(SNMP_MSG_GETBULK);
        pdu->non_repeaters = 0;
        pdu->max_repetitions = 10; // Количество повторений для каждого OID

        // Добавляем все OID в запрос
        for (const auto& oid_str : oids) {
            oid anOID[MAX_OID_LEN];
            size_t anOID_len = MAX_OID_LEN;
            
            if (read_objid(oid_str.c_str(), anOID, &anOID_len)) {
                snmp_add_null_var(pdu, anOID, anOID_len);
            } else {
                std::cerr << "Warning: Invalid OID skipped: " << oid_str << std::endl;
            }
        }

        int status = snmp_synch_response(ss, pdu, &response);
        bool success = false;
        results.clear();

        if (status == STAT_SUCCESS && response->errstat == SNMP_ERR_NOERROR) {
            variable_list *vars = response->variables;
            while (vars) {
                char oid_buf[1024];
                char value_buf[1024];
                
                // Получаем строковое представление OID
                snprint_objid(oid_buf, sizeof(oid_buf), vars->name, vars->name_length);
                // Получаем значение
                snprint_value(value_buf, sizeof(value_buf), vars->name, vars->name_length, vars);
                
                results.emplace_back(oid_buf, value_buf);
                vars = vars->next_variable;
            }
            success = true;
        } else {
            std::cerr << "Error in bulk request" << std::endl;
        }

        if (response) {
            snmp_free_pdu(response);
        }
        if (ss) {
            snmp_close(ss);
            ss = nullptr;
        }

        return success;
    }

private:
    void cleanup() {
        if (response) {
            snmp_free_pdu(response);
            response = nullptr;
        }
        if (ss) {
            snmp_close(ss);
            ss = nullptr;
        }
    }
};

using StringPair = std::pair<std::string, std::string>;

// Пример использования
int main(int argc, char *argv[])
{
    if (argc == 1)
    {
        std::cerr << "Error in main(). Invalid number of arguments!" << std::endl;
        abort();
    }

    std::vector<StringPair> results;
    std::vector<std::string> oids(argc - 1);

    uint32_t argId = 1;

    for (auto& it : oids)
    {
        it = argv[argId];
        argId++;
    }

    for (auto it : oids)
        std::cout << "oid: " << it << std::endl;

    // Создаем клиент для подключения к localhost с community "public"
    SNMPClient client("127.0.0.1", "public", SNMP_VERSION_2c);
    
    if (client.getMultipleOIDs(oids, results)) {
        std::cout << "\nMultiple OIDs result:" << std::endl;
        for (const auto& [oid, value] : results) {
            std::cout << oid << " = " << value << std::endl;
        }
    }
    
    return 0;
}