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

    if (!read_objid(oid_str.c_str(), anOID, &anOID_len)) {
        std::cerr << "Error: Invalid OID format: " << oid_str << std::endl;
        return false;
    }

    // Create session on the stack — fresh each time!
    snmp_session session;
    snmp_sess_init(&session);

    //  Copy strings to avoid dangling pointers
    session.peername = strdup(peer_ip.c_str());
    session.version = snmp_version;
    session.community = (u_char*)strdup(community.c_str());
    session.community_len = community.length();

    snmp_session* ss = snmp_open(&session);
    if (!ss) {
        std::cerr << "Error: Failed to open SNMP session" << std::endl;
        //  Free duplicated strings
        free(session.peername);
        free(session.community);
        return false;
    }

    snmp_pdu* pdu = snmp_pdu_create(SNMP_MSG_GET);
    snmp_add_null_var(pdu, anOID, anOID_len);

    snmp_pdu* response = nullptr;
    int status = snmp_synch_response(ss, pdu, &response);

    bool success = false;
    result.clear();

    if (status == STAT_SUCCESS && response && response->errstat == SNMP_ERR_NOERROR) {
        variable_list* vars = response->variables;
        if (vars) {
            char buf[1024];
            snprint_value(buf, sizeof(buf), vars->name, vars->name_length, vars);
            result = buf;
            success = true;
        }
    } else {
        if (status == STAT_TIMEOUT) {
            std::cerr << "Error: Timeout" << std::endl;
        } else if (response && response->errstat != SNMP_ERR_NOERROR) {
            std::cerr << "Error in packet: " << snmp_errstring(response->errstat) << std::endl;
        } else {
            std::cerr << "Error: SNMP request failed (status=" << status << ")" << std::endl;
        }
    }

    if (response) snmp_free_pdu(response);
    snmp_close(ss);
    free(session.peername);
    free(session.community);

    return success;
}

bool walkOID(const std::string& base_oid_str, std::vector<std::pair<std::string, std::string>>& results) {
    oid base_oid[MAX_OID_LEN];
    size_t base_oid_len = MAX_OID_LEN;

    if (!read_objid(base_oid_str.c_str(), base_oid, &base_oid_len)) {
        std::cerr << "Error: Invalid base OID: " << base_oid_str << std::endl;
        return false;
    }

    results.clear();

    // Prepare session (on stack)
    snmp_session session;
    snmp_sess_init(&session);
    session.peername = strdup(peer_ip.c_str());
    session.version = snmp_version;
    session.community = (u_char*)strdup(community.c_str());
    session.community_len = community.length();

    snmp_session* ss = snmp_open(&session);
    if (!ss) {
        std::cerr << "Error: Failed to open SNMP session" << std::endl;
        free(session.peername);
        free(session.community);
        return false;
    }

    bool success = true;
    oid current_oid[MAX_OID_LEN];
    size_t current_oid_len = base_oid_len;
    memcpy(current_oid, base_oid, base_oid_len * sizeof(oid));

    while (success) {
        snmp_pdu* pdu = snmp_pdu_create(
            (snmp_version == SNMP_VERSION_1) ? SNMP_MSG_GETNEXT : SNMP_MSG_GETBULK
        );

        if (snmp_version != SNMP_VERSION_1) {
            pdu->non_repeaters = 0;
            pdu->max_repetitions = 10; // Adjust as needed
        }

        snmp_add_null_var(pdu, current_oid, current_oid_len);

        snmp_pdu* response = nullptr;
        int status = snmp_synch_response(ss, pdu, &response);

        if (status != STAT_SUCCESS || !response) {
            std::cerr << "Error: Request failed (status=" << status << ")" << std::endl;
            success = false;
            if (response) snmp_free_pdu(response);
            break;
        }

        if (response->errstat != SNMP_ERR_NOERROR) {
            std::cerr << "Error in response: " << snmp_errstring(response->errstat) << std::endl;
            snmp_free_pdu(response);
            success = false;
            break;
        }

        variable_list* vars = response->variables;
        if (!vars) {
            // End of MIB or no data
            snmp_free_pdu(response);
            break;
        }

        bool found_in_subtree = false;
        for (variable_list* vp = vars; vp; vp = vp->next_variable) {
            // Check if this OID is still under base_oid
            if (vp->name_length < base_oid_len) {
                // Shorter than base → outside subtree
                snmp_free_pdu(response);
                goto walk_done;
            }

            if (memcmp(vp->name, base_oid, base_oid_len * sizeof(oid)) != 0) {
                // Prefix doesn't match → outside subtree
                snmp_free_pdu(response);
                goto walk_done;
            }

            found_in_subtree = true;

            char oid_buf[1024];
            char value_buf[1024];
            snprint_objid(oid_buf, sizeof(oid_buf), vp->name, vp->name_length);
            snprint_value(value_buf, sizeof(value_buf), vp->name, vp->name_length, vp);

            results.emplace_back(oid_buf, value_buf);

            // Prepare next OID for next request (use last OID in response)
            current_oid_len = vp->name_length;
            if (current_oid_len > MAX_OID_LEN) current_oid_len = MAX_OID_LEN;
            memcpy(current_oid, vp->name, current_oid_len * sizeof(oid));
        }

        snmp_free_pdu(response);

        if (!found_in_subtree) {
            break;
        }
    }

walk_done:
    snmp_close(ss);
    free(session.peername);
    free(session.community);
    return success && !results.empty();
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
    if (argc != 2 && argc != 3)
    {
        std::cerr << "Error in main(). Invalid number of arguments!" << std::endl;
        abort();
    }

    std::vector<std::string> oids(argc - 1);

    uint32_t argId = 1;

    for (auto& it : oids)
    {
        it = argv[argId];
        argId++;
    }

    std::cout << "oid: " << oids[0] << std::endl;

    // Создаем клиент для подключения к localhost с community "public"
    SNMPClient client("127.0.0.1", "public", SNMP_VERSION_2c);

    if (argc == 3)
    {
        std::vector<std::pair<std::string, std::string>> results;

        if (client.walkOID(argv[1], results))
        {
            for (const auto& [oid, value] : results)
            {
                std::cout << oid << " = " << value << std::endl;
            }
        }
        else
        {
            std::cerr << "Walk failed." << std::endl;
            return 1;
        }
    }
    else if (argc == 2)
    {
        std::string res;
        client.getOID(oids[0], res);
        std::cout << "OID: " << oids[0] << " = " << res << std::endl;
    }

    return 0;
}