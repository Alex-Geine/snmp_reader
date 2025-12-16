Установка SNMP демона:

```
sudo apt update
sudo apt install snmpd snmp
```

Настройка:
```
sudo cp /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.backup
sudo nano /etc/snmp/snmpd.conf
```

Удалить все и вставить:
```
# Слушать подключения на всех интерфейсах (0.0.0.0)
agentAddress udp:161

# Добавляем системную информацию
sysLocation "Home Data Center"
sysContact "admin@example.com"
sysName "my-linux-server"

# Определяем Community String (как пароль)
# Формат: rocommunity <community_string> <source_network>
rocommunity public 127.0.0.1
```

Запуск демона:
```
# Перезапустим демон, чтобы он применил новые настройки
sudo systemctl restart snmpd

# Включим автозагрузку при старте системы
sudo systemctl enable snmpd

# Проверим статус, что всё работает без ошибок
sudo systemctl status snmpd
```

Проверка работоспособности:
```
# Запрос с локального хоста
snmpwalk -v2c -c public 127.0.0.1 .1.3.6.1.2.1.1.1.0

# Или более простой запрос системного описания
snmpget -v2c -c public 127.0.0.1 .1.3.6.1.2.1.1.1.0
```

Установка библиотеки:
```
# Обновление пакетов
sudo apt update

# Установка клиента, сервера и библиотек разработки
sudo apt install -y snmp snmpd snmp-mibs-downloader libsnmp-dev

# Установка инструментов для разработки
sudo apt install -y snmp-mibs-downloader libsnmp-dev snmp
```

# Структура OID дерева

```
.1 - корень ISO

.1.3 - ISO Identified Organization

.1.3.6 - US Department of Defense

.1.3.6.1 - Internet

.1.3.6.1.2 - IETF Management

.1.3.6.1.2.1 - MIB-2 (основная ветка)
```