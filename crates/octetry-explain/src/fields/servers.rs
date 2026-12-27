//! Servers: files, mail and remote control.

use super::Entry;

pub(super) static ENTRIES: &[Entry] = &[
    (
        "ftp.line",
        [
            "One line of the conversation, which is plain text.",
            "Une ligne de la conversation, qui est en texte lisible.",
            "Una línea de la conversación, que es texto legible.",
            "Eine Zeile des Gesprächs, das aus lesbarem Text besteht.",
            "Одна строка диалога, который ведётся обычным текстом.",
        ],
    ),
    (
        "ftp.request.command",
        [
            "What the client asks the server to do.",
            "Ce que le client demande au serveur.",
            "Lo que el cliente pide al servidor.",
            "Was der Client vom Server verlangt.",
            "Что клиент просит сделать сервер.",
        ],
    ),
    (
        "ftp.request.arg",
        [
            "Details of the command, such as a name. Without encryption, a password can be read here.",
            "Détails de la commande, comme un nom. Sans chiffrement, un mot de passe est lisible ici.",
            "Detalles de la orden, como un nombre. Sin cifrado, aquí se puede leer una contraseña.",
            "Angaben zum Befehl, etwa ein Name. Ohne Verschlüsselung ist hier auch ein Passwort lesbar.",
            "Подробности команды, например имя. Без шифрования здесь можно прочитать и пароль.",
        ],
    ),
    (
        "ftp.response.status",
        [
            "Result as a number: from 400, the server refuses or fails.",
            "Résultat sous forme de nombre\u{a0}: à partir de 400, le serveur refuse ou échoue.",
            "Resultado en forma de número: a partir de 400, el servidor rechaza o falla.",
            "Ergebnis als Zahl: Ab 400 lehnt der Server ab oder scheitert.",
            "Результат в виде числа: от 400 — отказ или ошибка сервера.",
        ],
    ),
    (
        "ftp.response.text",
        [
            "Explanation written by the server.",
            "Explication écrite par le serveur.",
            "Explicación escrita por el servidor.",
            "Vom Server geschriebene Erklärung.",
            "Пояснение, написанное сервером.",
        ],
    ),
    (
        "smtp.line",
        [
            "One line of the conversation, which is plain text.",
            "Une ligne de la conversation, qui est en texte lisible.",
            "Una línea de la conversación, que es texto legible.",
            "Eine Zeile des Gesprächs, das aus lesbarem Text besteht.",
            "Одна строка диалога, который ведётся обычным текстом.",
        ],
    ),
    (
        "smtp.request.command",
        [
            "What the client asks the server to do.",
            "Ce que le client demande au serveur.",
            "Lo que el cliente pide al servidor.",
            "Was der Client vom Server verlangt.",
            "Что клиент просит сделать сервер.",
        ],
    ),
    (
        "smtp.request.arg",
        [
            "Details of the command, such as a name. Without encryption, a password can be read here.",
            "Détails de la commande, comme un nom. Sans chiffrement, un mot de passe est lisible ici.",
            "Detalles de la orden, como un nombre. Sin cifrado, aquí se puede leer una contraseña.",
            "Angaben zum Befehl, etwa ein Name. Ohne Verschlüsselung ist hier auch ein Passwort lesbar.",
            "Подробности команды, например имя. Без шифрования здесь можно прочитать и пароль.",
        ],
    ),
    (
        "smtp.response.status",
        [
            "Result as a number: from 400, the server refuses or fails.",
            "Résultat sous forme de nombre\u{a0}: à partir de 400, le serveur refuse ou échoue.",
            "Resultado en forma de número: a partir de 400, el servidor rechaza o falla.",
            "Ergebnis als Zahl: Ab 400 lehnt der Server ab oder scheitert.",
            "Результат в виде числа: от 400 — отказ или ошибка сервера.",
        ],
    ),
    (
        "smtp.response.text",
        [
            "Explanation written by the server.",
            "Explication écrite par le serveur.",
            "Explicación escrita por el servidor.",
            "Vom Server geschriebene Erklärung.",
            "Пояснение, написанное сервером.",
        ],
    ),
    (
        "pop.line",
        [
            "One line of the conversation, which is plain text.",
            "Une ligne de la conversation, qui est en texte lisible.",
            "Una línea de la conversación, que es texto legible.",
            "Eine Zeile des Gesprächs, das aus lesbarem Text besteht.",
            "Одна строка диалога, который ведётся обычным текстом.",
        ],
    ),
    (
        "pop.request.command",
        [
            "What the client asks the server to do.",
            "Ce que le client demande au serveur.",
            "Lo que el cliente pide al servidor.",
            "Was der Client vom Server verlangt.",
            "Что клиент просит сделать сервер.",
        ],
    ),
    (
        "pop.request.arg",
        [
            "Details of the command, such as a name. Without encryption, a password can be read here.",
            "Détails de la commande, comme un nom. Sans chiffrement, un mot de passe est lisible ici.",
            "Detalles de la orden, como un nombre. Sin cifrado, aquí se puede leer una contraseña.",
            "Angaben zum Befehl, etwa ein Name. Ohne Verschlüsselung ist hier auch ein Passwort lesbar.",
            "Подробности команды, например имя. Без шифрования здесь можно прочитать и пароль.",
        ],
    ),
    (
        "pop.response.status",
        [
            "Result: +OK if the server accepts, -ERR if it refuses.",
            "Résultat\u{a0}: +OK si le serveur accepte, -ERR s'il refuse.",
            "Resultado: +OK si el servidor acepta, -ERR si rechaza.",
            "Ergebnis: +OK, wenn der Server zustimmt, -ERR, wenn er ablehnt.",
            "Результат: +OK — сервер согласен, -ERR — отказ.",
        ],
    ),
    (
        "pop.response.text",
        [
            "Explanation written by the server.",
            "Explication écrite par le serveur.",
            "Explicación escrita por el servidor.",
            "Vom Server geschriebene Erklärung.",
            "Пояснение, написанное сервером.",
        ],
    ),
    (
        "imap.line",
        [
            "One line of the conversation, which is plain text.",
            "Une ligne de la conversation, qui est en texte lisible.",
            "Una línea de la conversación, que es texto legible.",
            "Eine Zeile des Gesprächs, das aus lesbarem Text besteht.",
            "Одна строка диалога, который ведётся обычным текстом.",
        ],
    ),
    (
        "imap.tag",
        [
            "Mark chosen by the client. The answer repeats it, so that each command finds its result; * is a message without a command.",
            "Repère choisi par le client. La réponse le répète pour relier chaque commande à son résultat\u{a0}; * signale un message sans commande.",
            "Marca elegida por el cliente. La respuesta la repite para unir cada orden con su resultado; * es un mensaje sin orden.",
            "Vom Client gewählte Marke. Die Antwort wiederholt sie, damit jeder Befehl sein Ergebnis findet; * ist eine Meldung ohne Befehl.",
            "Метка, выбранная клиентом. Ответ её повторяет, чтобы связать команду с результатом; * — сообщение без команды.",
        ],
    ),
    (
        "imap.request.command",
        [
            "What the client asks the server to do.",
            "Ce que le client demande au serveur.",
            "Lo que el cliente pide al servidor.",
            "Was der Client vom Server verlangt.",
            "Что клиент просит сделать сервер.",
        ],
    ),
    (
        "imap.request.arg",
        [
            "Details of the command, such as a name. Without encryption, a password can be read here.",
            "Détails de la commande, comme un nom. Sans chiffrement, un mot de passe est lisible ici.",
            "Detalles de la orden, como un nombre. Sin cifrado, aquí se puede leer una contraseña.",
            "Angaben zum Befehl, etwa ein Name. Ohne Verschlüsselung ist hier auch ein Passwort lesbar.",
            "Подробности команды, например имя. Без шифрования здесь можно прочитать и пароль.",
        ],
    ),
    (
        "imap.response.status",
        [
            "Result: OK if the server accepts, NO if it refuses, BAD if it does not understand.",
            "Résultat\u{a0}: OK si le serveur accepte, NO s'il refuse, BAD s'il ne comprend pas.",
            "Resultado: OK si el servidor acepta, NO si rechaza, BAD si no entiende.",
            "Ergebnis: OK bei Zustimmung, NO bei Ablehnung, BAD bei Unverständnis.",
            "Результат: OK — согласие, NO — отказ, BAD — команда непонятна.",
        ],
    ),
    (
        "imap.response.text",
        [
            "Explanation written by the server.",
            "Explication écrite par le serveur.",
            "Explicación escrita por el servidor.",
            "Vom Server geschriebene Erklärung.",
            "Пояснение, написанное сервером.",
        ],
    ),
    (
        "ssh.protocol",
        [
            "Version of SSH and name of the program, sent first by each side.",
            "Version de SSH et nom du programme, envoyés en premier par chaque côté.",
            "Versión de SSH y nombre del programa, enviados primero por cada lado.",
            "SSH-Version und Programmname; jede Seite sendet sie zuerst.",
            "Версия SSH и название программы; каждая сторона отправляет их первыми.",
        ],
    ),
    (
        "ssh.packet",
        [
            "Packet sent before encryption starts.",
            "Paquet envoyé avant le début du chiffrement.",
            "Paquete enviado antes de que empiece el cifrado.",
            "Paket vor Beginn der Verschlüsselung.",
            "Пакет, отправленный до начала шифрования.",
        ],
    ),
    (
        "ssh.packet_length",
        [
            "Size of the packet in bytes, without this field.",
            "Taille du paquet en octets, sans ce champ.",
            "Tamaño del paquete en bytes, sin este campo.",
            "Größe des Pakets in Byte, ohne dieses Feld.",
            "Размер пакета в байтах без этого поля.",
        ],
    ),
    (
        "ssh.padding_length",
        [
            "Number of filler bytes at the end.",
            "Nombre d'octets de remplissage à la fin.",
            "Número de bytes de relleno al final.",
            "Anzahl der Füllbytes am Ende.",
            "Число байтов заполнения в конце.",
        ],
    ),
    (
        "ssh.message_code",
        [
            "What the packet is for.",
            "Rôle du paquet.",
            "Para qué sirve el paquete.",
            "Zweck des Pakets.",
            "Назначение пакета.",
        ],
    ),
    (
        "ssh.payload",
        [
            "Content that octetry does not decode.",
            "Contenu qu'octetry ne décode pas.",
            "Contenido que octetry no decodifica.",
            "Inhalt, den octetry nicht dekodiert.",
            "Содержимое, которое octetry не разбирает.",
        ],
    ),
    (
        "ssh.padding_string",
        [
            "Filler bytes, which hide the real size.",
            "Octets de remplissage, qui masquent la vraie taille.",
            "Bytes de relleno, que ocultan el tamaño real.",
            "Füllbytes, die die wahre Größe verbergen.",
            "Байты заполнения, скрывающие настоящий размер.",
        ],
    ),
    (
        "ssh.cookie",
        [
            "Random bytes that make each connection unique.",
            "Octets aléatoires qui rendent chaque connexion unique.",
            "Bytes aleatorios que hacen única cada conexión.",
            "Zufallsbytes, die jede Verbindung einmalig machen.",
            "Случайные байты, делающие каждое соединение уникальным.",
        ],
    ),
    (
        "ssh.kex_algorithms",
        [
            "Methods accepted to agree on a secret, by preference.",
            "Méthodes acceptées pour convenir d'un secret, par préférence.",
            "Métodos aceptados para acordar un secreto, por preferencia.",
            "Akzeptierte Verfahren für die Einigung auf ein Geheimnis, nach Vorliebe.",
            "Допустимые способы согласования секрета в порядке предпочтения.",
        ],
    ),
    (
        "ssh.server_host_key_algorithms",
        [
            "Kinds of key accepted to prove the identity of the server.",
            "Types de clé acceptés pour prouver l'identité du serveur.",
            "Tipos de clave aceptados para demostrar la identidad del servidor.",
            "Akzeptierte Schlüsselarten für den Identitätsnachweis des Servers.",
            "Допустимые виды ключей для подтверждения личности сервера.",
        ],
    ),
    (
        "ssh.encryption_algorithms_client_to_server",
        [
            "Ciphers accepted from the client to the server.",
            "Chiffrements acceptés du client vers le serveur.",
            "Cifrados aceptados del cliente al servidor.",
            "Akzeptierte Verschlüsselungen vom Client zum Server.",
            "Допустимые шифры от клиента к серверу.",
        ],
    ),
    (
        "ssh.encryption_algorithms_server_to_client",
        [
            "Ciphers accepted from the server to the client.",
            "Chiffrements acceptés du serveur vers le client.",
            "Cifrados aceptados del servidor al cliente.",
            "Akzeptierte Verschlüsselungen vom Server zum Client.",
            "Допустимые шифры от сервера к клиенту.",
        ],
    ),
    (
        "ssh.mac_algorithms_client_to_server",
        [
            "Ways accepted to detect altered data from the client to the server.",
            "Méthodes acceptées pour détecter des données modifiées du client vers le serveur.",
            "Métodos aceptados para detectar datos alterados del cliente al servidor.",
            "Akzeptierte Verfahren gegen veränderte Daten vom Client zum Server.",
            "Допустимые способы обнаружить изменение данных от клиента к серверу.",
        ],
    ),
    (
        "ssh.mac_algorithms_server_to_client",
        [
            "Ways accepted to detect altered data from the server to the client.",
            "Méthodes acceptées pour détecter des données modifiées du serveur vers le client.",
            "Métodos aceptados para detectar datos alterados del servidor al cliente.",
            "Akzeptierte Verfahren gegen veränderte Daten vom Server zum Client.",
            "Допустимые способы обнаружить изменение данных от сервера к клиенту.",
        ],
    ),
    (
        "ssh.compression_algorithms_client_to_server",
        [
            "Compressions accepted from the client to the server.",
            "Compressions acceptées du client vers le serveur.",
            "Compresiones aceptadas del cliente al servidor.",
            "Akzeptierte Kompressionen vom Client zum Server.",
            "Допустимые методы сжатия от клиента к серверу.",
        ],
    ),
    (
        "ssh.compression_algorithms_server_to_client",
        [
            "Compressions accepted from the server to the client.",
            "Compressions acceptées du serveur vers le client.",
            "Compresiones aceptadas del servidor al cliente.",
            "Akzeptierte Kompressionen vom Server zum Client.",
            "Допустимые методы сжатия от сервера к клиенту.",
        ],
    ),
    (
        "ssh.languages_client_to_server",
        [
            "Languages wanted from the client to the server.",
            "Langues souhaitées du client vers le serveur.",
            "Idiomas deseados del cliente al servidor.",
            "Gewünschte Sprachen vom Client zum Server.",
            "Желаемые языки от клиента к серверу.",
        ],
    ),
    (
        "ssh.languages_server_to_client",
        [
            "Languages wanted from the server to the client.",
            "Langues souhaitées du serveur vers le client.",
            "Idiomas deseados del servidor al cliente.",
            "Gewünschte Sprachen vom Server zum Client.",
            "Желаемые языки от сервера к клиенту.",
        ],
    ),
    (
        "ssh.first_kex_packet_follows",
        [
            "True if the sender does not wait for the answer to continue.",
            "Vrai si l'émetteur n'attend pas la réponse pour continuer.",
            "Verdadero si el emisor no espera la respuesta para continuar.",
            "Wahr, wenn der Absender ohne auf Antwort zu warten fortfährt.",
            "Истина, если отправитель продолжает, не дожидаясь ответа.",
        ],
    ),
];
