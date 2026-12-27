//! Calls, file sharing, connected objects and network equipment.

use super::Entry;

pub(super) static ENTRIES: &[Entry] = &[
    (
        "stun.type",
        [
            "Role and purpose of the message, in one number.",
            "Rôle et but du message, en un seul nombre.",
            "Función y objetivo del mensaje, en un solo número.",
            "Rolle und Zweck der Nachricht in einer Zahl.",
            "Роль и цель сообщения одним числом.",
        ],
    ),
    (
        "stun.type.class",
        [
            "Request, answer or error.",
            "Demande, réponse ou erreur.",
            "Petición, respuesta o error.",
            "Anfrage, Antwort oder Fehler.",
            "Запрос, ответ или ошибка.",
        ],
    ),
    (
        "stun.type.method",
        [
            "What is asked. Binding asks which address is seen from outside.",
            "Ce qui est demandé. Binding demande quelle adresse est vue de l'extérieur.",
            "Lo que se pide. Binding pregunta qué dirección se ve desde fuera.",
            "Was verlangt wird. Binding fragt, welche Adresse von außen sichtbar ist.",
            "Что запрашивается. Binding спрашивает, какой адрес виден снаружи.",
        ],
    ),
    (
        "stun.length",
        [
            "Size of the attributes in bytes.",
            "Taille des attributs en octets.",
            "Tamaño de los atributos en bytes.",
            "Größe der Attribute in Byte.",
            "Размер атрибутов в байтах.",
        ],
    ),
    (
        "stun.id",
        [
            "Random number that links an answer to its request.",
            "Nombre aléatoire qui relie une réponse à sa demande.",
            "Número aleatorio que une una respuesta con su petición.",
            "Zufallszahl, die eine Antwort ihrer Anfrage zuordnet.",
            "Случайное число, связывающее ответ с запросом.",
        ],
    ),
    (
        "stun.attribute",
        [
            "One piece of information in the message.",
            "Une information du message.",
            "Una información del mensaje.",
            "Eine Angabe in der Nachricht.",
            "Один элемент данных сообщения.",
        ],
    ),
    (
        "stun.att.type",
        [
            "What this piece of information is.",
            "Nature de cette information.",
            "Qué es esta información.",
            "Art dieser Angabe.",
            "Что это за данные.",
        ],
    ),
    (
        "stun.att.length",
        [
            "Size of the value in bytes.",
            "Taille de la valeur en octets.",
            "Tamaño del valor en bytes.",
            "Größe des Werts in Byte.",
            "Размер значения в байтах.",
        ],
    ),
    (
        "stun.att.value",
        [
            "Content that octetry does not decode.",
            "Contenu qu'octetry ne décode pas.",
            "Contenido que octetry no decodifica.",
            "Inhalt, den octetry nicht dekodiert.",
            "Содержимое, которое octetry не разбирает.",
        ],
    ),
    (
        "stun.att.text",
        [
            "Text of this attribute, such as a user or program name.",
            "Texte de cet attribut, comme un nom d'utilisateur ou de programme.",
            "Texto de este atributo, como un nombre de usuario o de programa.",
            "Text dieses Attributs, etwa ein Benutzer- oder Programmname.",
            "Текст атрибута, например имя пользователя или программы.",
        ],
    ),
    (
        "stun.att.ipv4",
        [
            "Address given in the message, for example the public address of a machine.",
            "Adresse donnée dans le message, par exemple l'adresse publique d'une machine.",
            "Dirección indicada en el mensaje, por ejemplo la dirección pública de un equipo.",
            "In der Nachricht genannte Adresse, etwa die öffentliche eines Geräts.",
            "Адрес из сообщения, например внешний адрес устройства.",
        ],
    ),
    (
        "stun.att.ipv6",
        [
            "IPv6 address given in the message.",
            "Adresse IPv6 donnée dans le message.",
            "Dirección IPv6 indicada en el mensaje.",
            "In der Nachricht genannte IPv6-Adresse.",
            "Адрес IPv6 из сообщения.",
        ],
    ),
    (
        "stun.att.port",
        [
            "Port that goes with the address.",
            "Port associé à l'adresse.",
            "Puerto que acompaña a la dirección.",
            "Port zur Adresse.",
            "Порт, относящийся к адресу.",
        ],
    ),
    (
        "stun.att.error",
        [
            "Why the request failed. 401 asks to log in.",
            "Raison de l'échec. 401 demande de s'identifier.",
            "Motivo del fallo. 401 pide identificarse.",
            "Grund des Scheiterns. 401 verlangt eine Anmeldung.",
            "Причина отказа. 401 требует войти.",
        ],
    ),
    (
        "rtp.version",
        [
            "Version of RTP, always 2.",
            "Version de RTP, toujours 2.",
            "Versión de RTP, siempre 2.",
            "RTP-Version, immer 2.",
            "Версия RTP, всегда 2.",
        ],
    ),
    (
        "rtp.padding",
        [
            "True if filler bytes end the packet.",
            "Vrai si des octets de remplissage terminent le paquet.",
            "Verdadero si el paquete termina con bytes de relleno.",
            "Wahr, wenn das Paket mit Füllbytes endet.",
            "Истина, если пакет заканчивается байтами заполнения.",
        ],
    ),
    (
        "rtp.ext",
        [
            "True if the header has an extension.",
            "Vrai si l'en-tête a une extension.",
            "Verdadero si la cabecera tiene una extensión.",
            "Wahr, wenn der Header eine Erweiterung hat.",
            "Истина, если у заголовка есть расширение.",
        ],
    ),
    (
        "rtp.cc",
        [
            "Number of streams mixed into this one.",
            "Nombre de flux mélangés dans celui-ci.",
            "Número de flujos mezclados en este.",
            "Anzahl der hier gemischten Datenströme.",
            "Число потоков, смешанных в этом.",
        ],
    ),
    (
        "rtp.marker",
        [
            "Marks an event, such as the end of an image or the start of speech.",
            "Signale un événement, comme la fin d'une image ou le début d'une parole.",
            "Señala un evento, como el final de una imagen o el comienzo de la voz.",
            "Markiert ein Ereignis, etwa das Ende eines Bildes oder den Beginn von Sprache.",
            "Отмечает событие, например конец изображения или начало речи.",
        ],
    ),
    (
        "rtp.p_type",
        [
            "Format of the sound or video. From 96, it was agreed on when the call was set up.",
            "Format du son ou de la vidéo. À partir de 96, il a été convenu à l'établissement de l'appel.",
            "Formato del sonido o del vídeo. A partir de 96, se acordó al establecer la llamada.",
            "Format von Ton oder Bild. Ab 96 wurde es beim Rufaufbau vereinbart.",
            "Формат звука или видео. Начиная с 96 он согласован при установке вызова.",
        ],
    ),
    (
        "rtp.seq",
        [
            "Number of the packet. A gap means that sound or video was lost.",
            "Numéro du paquet. Un trou signifie que du son ou de la vidéo a été perdu.",
            "Número del paquete. Un hueco significa que se perdió sonido o vídeo.",
            "Nummer des Pakets. Eine Lücke bedeutet verlorenen Ton oder verlorenes Bild.",
            "Номер пакета. Пропуск означает потерю звука или видео.",
        ],
    ),
    (
        "rtp.timestamp",
        [
            "When to play this content, in units that depend on the format.",
            "Moment où jouer ce contenu, dans une unité qui dépend du format.",
            "Cuándo reproducir este contenido, en una unidad que depende del formato.",
            "Wann der Inhalt abgespielt wird; die Einheit hängt vom Format ab.",
            "Когда воспроизвести содержимое; единица зависит от формата.",
        ],
    ),
    (
        "rtp.ssrc",
        [
            "Number that identifies the stream.",
            "Numéro qui identifie le flux.",
            "Número que identifica el flujo.",
            "Nummer, die den Datenstrom kennzeichnet.",
            "Номер, определяющий поток.",
        ],
    ),
    (
        "rtp.csrc",
        [
            "Number of a stream mixed into this one.",
            "Numéro d'un flux mélangé dans celui-ci.",
            "Número de un flujo mezclado en este.",
            "Nummer eines hier eingemischten Datenstroms.",
            "Номер потока, смешанного с этим.",
        ],
    ),
    (
        "rtp.ext.profile",
        [
            "Kind of extension.",
            "Type d'extension.",
            "Tipo de extensión.",
            "Art der Erweiterung.",
            "Вид расширения.",
        ],
    ),
    (
        "rtp.ext.len",
        [
            "Size of the extension, in words of 4 bytes.",
            "Taille de l'extension, en mots de 4 octets.",
            "Tamaño de la extensión, en palabras de 4 bytes.",
            "Größe der Erweiterung in Wörtern zu 4 Byte.",
            "Размер расширения в словах по 4 байта.",
        ],
    ),
    (
        "rtp.ext.data",
        [
            "Content of the extension.",
            "Contenu de l'extension.",
            "Contenido de la extensión.",
            "Inhalt der Erweiterung.",
            "Содержимое расширения.",
        ],
    ),
    (
        "sip.start_line",
        [
            "First line: the request, or the result.",
            "Première ligne\u{a0}: la demande, ou le résultat.",
            "Primera línea: la petición o el resultado.",
            "Erste Zeile: die Anfrage oder das Ergebnis.",
            "Первая строка: запрос или результат.",
        ],
    ),
    (
        "sip.method",
        [
            "What is asked: INVITE calls, BYE hangs up, REGISTER says where to be reached.",
            "Ce qui est demandé\u{a0}: INVITE appelle, BYE raccroche, REGISTER indique où être joint.",
            "Lo que se pide: INVITE llama, BYE cuelga, REGISTER indica dónde localizar.",
            "Was verlangt wird: INVITE ruft an, BYE legt auf, REGISTER meldet die Erreichbarkeit.",
            "Что требуется: INVITE — вызов, BYE — завершение, REGISTER — где найти абонента.",
        ],
    ),
    (
        "sip.r_uri",
        [
            "Address the request is for.",
            "Adresse visée par la demande.",
            "Dirección a la que va la petición.",
            "Adresse, für die die Anfrage bestimmt ist.",
            "Адрес, которому предназначен запрос.",
        ],
    ),
    (
        "sip.status_code",
        [
            "Result: 180 is ringing, 200 is accepted, from 400 the call fails.",
            "Résultat\u{a0}: 180 sonne, 200 est accepté, à partir de 400 l'appel échoue.",
            "Resultado: 180 suena, 200 aceptado, a partir de 400 la llamada falla.",
            "Ergebnis: 180 klingelt, 200 angenommen, ab 400 scheitert der Anruf.",
            "Результат: 180 — звонит, 200 — принято, от 400 — вызов не удался.",
        ],
    ),
    (
        "sip.reason",
        [
            "Result in words.",
            "Résultat en toutes lettres.",
            "Resultado en palabras.",
            "Ergebnis in Worten.",
            "Результат словами.",
        ],
    ),
    (
        "sip.header",
        [
            "One line of information about the message.",
            "Une ligne d'information sur le message.",
            "Una línea de información sobre el mensaje.",
            "Eine Zeile mit Angaben zur Nachricht.",
            "Строка со сведениями о сообщении.",
        ],
    ),
    (
        "sip.header.name",
        [
            "Name of this information.",
            "Nom de cette information.",
            "Nombre de esta información.",
            "Name dieser Angabe.",
            "Название этих сведений.",
        ],
    ),
    (
        "sip.header.value",
        [
            "Value of this information.",
            "Valeur de cette information.",
            "Valor de esta información.",
            "Wert dieser Angabe.",
            "Значение этих сведений.",
        ],
    ),
    (
        "sip.from",
        [
            "Who started the exchange.",
            "Personne à l'origine de l'échange.",
            "Quién inició el intercambio.",
            "Wer den Austausch begonnen hat.",
            "Кто начал обмен.",
        ],
    ),
    (
        "sip.to",
        [
            "Who is wanted.",
            "Personne demandée.",
            "Persona solicitada.",
            "Wer gewünscht wird.",
            "Кого вызывают.",
        ],
    ),
    (
        "sip.call_id",
        [
            "Identifier shared by all the messages of a call.",
            "Identifiant commun à tous les messages d'un appel.",
            "Identificador común a todos los mensajes de una llamada.",
            "Kennung, die alle Nachrichten eines Anrufs teilen.",
            "Идентификатор, общий для всех сообщений вызова.",
        ],
    ),
    (
        "sip.cseq",
        [
            "Number and method of the request that this message is about.",
            "Numéro et méthode de la demande concernée.",
            "Número y método de la petición correspondiente.",
            "Nummer und Methode der zugehörigen Anfrage.",
            "Номер и метод запроса, к которому относится сообщение.",
        ],
    ),
    (
        "sip.user_agent",
        [
            "Phone or program used.",
            "Téléphone ou programme utilisé.",
            "Teléfono o programa usado.",
            "Verwendetes Telefon oder Programm.",
            "Используемый телефон или программа.",
        ],
    ),
    (
        "sip.content_type",
        [
            "Format of what follows, often the description of the call.",
            "Format de ce qui suit, souvent la description de l'appel.",
            "Formato de lo que sigue, a menudo la descripción de la llamada.",
            "Format des Folgenden, oft die Beschreibung des Anrufs.",
            "Формат дальнейшего содержимого, часто описание вызова.",
        ],
    ),
    (
        "smb2.length",
        [
            "Size of the messages that follow, in bytes.",
            "Taille des messages qui suivent, en octets.",
            "Tamaño de los mensajes que siguen, en bytes.",
            "Größe der folgenden Nachrichten in Byte.",
            "Размер следующих сообщений в байтах.",
        ],
    ),
    (
        "smb2.message",
        [
            "One request or answer.",
            "Une demande ou une réponse.",
            "Una petición o una respuesta.",
            "Eine Anfrage oder Antwort.",
            "Один запрос или ответ.",
        ],
    ),
    (
        "smb2.protocol_id",
        [
            "Generation of SMB, and whether the content is encrypted.",
            "Génération de SMB, et chiffrement éventuel du contenu.",
            "Generación de SMB y si el contenido está cifrado.",
            "SMB-Generation und ob der Inhalt verschlüsselt ist.",
            "Поколение SMB и признак шифрования содержимого.",
        ],
    ),
    (
        "smb2.credit.charge",
        [
            "Credits this request uses. They limit how much is asked at once.",
            "Crédits utilisés par cette demande. Ils limitent ce qui est demandé en même temps.",
            "Créditos que usa esta petición. Limitan cuánto se pide a la vez.",
            "Von der Anfrage verbrauchte Credits. Sie begrenzen gleichzeitige Anfragen.",
            "Кредиты, которые тратит запрос. Они ограничивают число одновременных запросов.",
        ],
    ),
    (
        "smb2.nt_status",
        [
            "Result: zero means success.",
            "Résultat\u{a0}: zéro signifie que tout a réussi.",
            "Resultado: cero significa éxito.",
            "Ergebnis: Null bedeutet Erfolg.",
            "Результат: ноль означает успех.",
        ],
    ),
    (
        "smb2.cmd",
        [
            "What is asked: open a file, read it, write it and so on.",
            "Ce qui est demandé\u{a0}: ouvrir un fichier, le lire, l'écrire, etc.",
            "Lo que se pide: abrir un archivo, leerlo, escribirlo, etc.",
            "Was verlangt wird: eine Datei öffnen, lesen, schreiben usw.",
            "Что требуется: открыть файл, прочитать, записать и так далее.",
        ],
    ),
    (
        "smb2.credits",
        [
            "Credits asked by the client, or given by the server.",
            "Crédits demandés par le client, ou accordés par le serveur.",
            "Créditos pedidos por el cliente o concedidos por el servidor.",
            "Vom Client gewünschte oder vom Server gewährte Credits.",
            "Кредиты, запрошенные клиентом или выданные сервером.",
        ],
    ),
    (
        "smb2.flags",
        [
            "Options of the message.",
            "Options du message.",
            "Opciones del mensaje.",
            "Optionen der Nachricht.",
            "Параметры сообщения.",
        ],
    ),
    (
        "smb2.flags.response",
        [
            "True for an answer from the server.",
            "Vrai pour une réponse du serveur.",
            "Verdadero si es una respuesta del servidor.",
            "Wahr bei einer Antwort des Servers.",
            "Истина, если это ответ сервера.",
        ],
    ),
    (
        "smb2.flags.signature",
        [
            "True if a signature protects the message against changes.",
            "Vrai si une signature protège le message contre les modifications.",
            "Verdadero si una firma protege el mensaje contra cambios.",
            "Wahr, wenn eine Signatur vor Änderungen schützt.",
            "Истина, если подпись защищает сообщение от изменений.",
        ],
    ),
    (
        "smb2.msg_id",
        [
            "Number that links an answer to its request.",
            "Numéro qui relie une réponse à sa demande.",
            "Número que une una respuesta con su petición.",
            "Nummer, die eine Antwort ihrer Anfrage zuordnet.",
            "Номер, связывающий ответ с запросом.",
        ],
    ),
    (
        "smb2.tid",
        [
            "Number of the shared folder in use.",
            "Numéro du dossier partagé utilisé.",
            "Número de la carpeta compartida en uso.",
            "Nummer der verwendeten Freigabe.",
            "Номер используемой общей папки.",
        ],
    ),
    (
        "smb2.aid",
        [
            "Number of an operation that takes time.",
            "Numéro d'une opération qui prend du temps.",
            "Número de una operación que tarda.",
            "Nummer eines länger dauernden Vorgangs.",
            "Номер длительной операции.",
        ],
    ),
    (
        "smb2.sesid",
        [
            "Number of the session of the user.",
            "Numéro de la session de l'utilisateur.",
            "Número de la sesión del usuario.",
            "Nummer der Benutzersitzung.",
            "Номер сеанса пользователя.",
        ],
    ),
    (
        "smb2.signature",
        [
            "Signature, or zeros if the message is not signed.",
            "Signature, ou des zéros si le message n'est pas signé.",
            "Firma, o ceros si el mensaje no está firmado.",
            "Signatur, oder Nullen ohne Signatur.",
            "Подпись или нули, если сообщение не подписано.",
        ],
    ),
    (
        "smb2.data",
        [
            "Content of the message, which octetry does not decode.",
            "Contenu du message, qu'octetry ne décode pas.",
            "Contenido del mensaje, que octetry no decodifica.",
            "Inhalt der Nachricht, den octetry nicht dekodiert.",
            "Содержимое сообщения, которое octetry не разбирает.",
        ],
    ),
    (
        "mqtt.message",
        [
            "One MQTT message.",
            "Un message MQTT.",
            "Un mensaje MQTT.",
            "Eine MQTT-Nachricht.",
            "Одно сообщение MQTT.",
        ],
    ),
    (
        "mqtt.msgtype",
        [
            "What the message does: connect, publish a value, subscribe.",
            "Rôle du message\u{a0}: se connecter, publier une valeur, s'abonner.",
            "Función del mensaje: conectarse, publicar un valor, suscribirse.",
            "Zweck der Nachricht: verbinden, einen Wert veröffentlichen, abonnieren.",
            "Назначение: подключиться, опубликовать значение, подписаться.",
        ],
    ),
    (
        "mqtt.qos",
        [
            "Delivery guarantee: 0 without confirmation, 1 at least once, 2 exactly once.",
            "Garantie de livraison\u{a0}: 0 sans confirmation, 1 au moins une fois, 2 exactement une fois.",
            "Garantía de entrega: 0 sin confirmación, 1 al menos una vez, 2 exactamente una vez.",
            "Zustellgarantie: 0 ohne Bestätigung, 1 mindestens einmal, 2 genau einmal.",
            "Гарантия доставки: 0 — без подтверждения, 1 — не менее раза, 2 — ровно один раз.",
        ],
    ),
    (
        "mqtt.retain",
        [
            "True if the server keeps this value for those who subscribe later.",
            "Vrai si le serveur garde cette valeur pour ceux qui s'abonneront plus tard.",
            "Verdadero si el servidor guarda este valor para quienes se suscriban después.",
            "Wahr, wenn der Server den Wert für spätere Abonnenten aufbewahrt.",
            "Истина, если сервер хранит значение для будущих подписчиков.",
        ],
    ),
    (
        "mqtt.len",
        [
            "Size of the rest of the message in bytes.",
            "Taille du reste du message en octets.",
            "Tamaño del resto del mensaje en bytes.",
            "Größe des restlichen Teils der Nachricht in Byte.",
            "Размер остальной части сообщения в байтах.",
        ],
    ),
    (
        "mqtt.protoname",
        [
            "Name of the protocol, always the same.",
            "Nom du protocole, toujours le même.",
            "Nombre del protocolo, siempre el mismo.",
            "Name des Protokolls, immer gleich.",
            "Название протокола, всегда одно и то же.",
        ],
    ),
    (
        "mqtt.ver",
        [
            "Version of MQTT.",
            "Version de MQTT.",
            "Versión de MQTT.",
            "MQTT-Version.",
            "Версия MQTT.",
        ],
    ),
    (
        "mqtt.conflag.uname",
        [
            "True if the device gives a user name.",
            "Vrai si l'appareil donne un nom d'utilisateur.",
            "Verdadero si el dispositivo da un nombre de usuario.",
            "Wahr, wenn das Gerät einen Benutzernamen nennt.",
            "Истина, если устройство сообщает имя пользователя.",
        ],
    ),
    (
        "mqtt.conflag.passwd",
        [
            "True if the device gives a password, readable in the packet.",
            "Vrai si l'appareil donne un mot de passe, lisible dans le paquet.",
            "Verdadero si el dispositivo da una contraseña, legible en el paquete.",
            "Wahr, wenn das Gerät ein Passwort nennt, das im Paket lesbar ist.",
            "Истина, если устройство передаёт пароль; его видно в пакете.",
        ],
    ),
    (
        "mqtt.kalive",
        [
            "Longest silence accepted before the connection is considered lost.",
            "Plus long silence accepté avant de considérer la connexion comme perdue.",
            "Silencio máximo antes de dar la conexión por perdida.",
            "Längste Stille, bevor die Verbindung als verloren gilt.",
            "Наибольшая пауза, после которой связь считается потерянной.",
        ],
    ),
    (
        "mqtt.clientid",
        [
            "Name the device gives itself.",
            "Nom que l'appareil se donne.",
            "Nombre que se da el dispositivo.",
            "Name, den sich das Gerät gibt.",
            "Имя, которое устройство выбрало себе.",
        ],
    ),
    (
        "mqtt.conack.val",
        [
            "Answer to the connection: zero means accepted.",
            "Réponse à la connexion\u{a0}: zéro signifie acceptée.",
            "Respuesta a la conexión: cero significa aceptada.",
            "Antwort auf die Verbindung: Null bedeutet angenommen.",
            "Ответ на подключение: ноль означает согласие.",
        ],
    ),
    (
        "mqtt.topic",
        [
            "Subject of the message, such as a room and a sensor.",
            "Sujet du message, comme une pièce et un capteur.",
            "Tema del mensaje, como una habitación y un sensor.",
            "Thema der Nachricht, etwa ein Raum und ein Sensor.",
            "Тема сообщения, например комната и датчик.",
        ],
    ),
    (
        "mqtt.msgid",
        [
            "Number that links a confirmation to its message.",
            "Numéro qui relie une confirmation à son message.",
            "Número que une una confirmación con su mensaje.",
            "Nummer, die eine Bestätigung ihrer Nachricht zuordnet.",
            "Номер, связывающий подтверждение с сообщением.",
        ],
    ),
    (
        "mqtt.msg",
        [
            "Content: the value published, or details that octetry does not decode.",
            "Contenu\u{a0}: la valeur publiée, ou des détails qu'octetry ne décode pas.",
            "Contenido: el valor publicado o detalles que octetry no decodifica.",
            "Inhalt: der veröffentlichte Wert oder nicht dekodierte Angaben.",
            "Содержимое: опубликованное значение или данные, которые octetry не разбирает.",
        ],
    ),
    (
        "snmp.version",
        [
            "Version of SNMP. Only version 3 can protect the messages.",
            "Version de SNMP. Seule la version 3 peut protéger les messages.",
            "Versión de SNMP. Solo la versión 3 puede proteger los mensajes.",
            "SNMP-Version. Nur Version 3 kann die Nachrichten schützen.",
            "Версия SNMP. Защитить сообщения может только версия 3.",
        ],
    ),
    (
        "snmp.community",
        [
            "Word that gives access, like a password, but sent in clear text.",
            "Mot qui donne l'accès, comme un mot de passe, mais envoyé en clair.",
            "Palabra que da acceso, como una contraseña, pero enviada sin cifrar.",
            "Zugangswort wie ein Passwort, aber im Klartext gesendet.",
            "Слово доступа вроде пароля, но передаётся открыто.",
        ],
    ),
    (
        "snmp.pdu",
        [
            "What the message does: read values, change them, answer or alert.",
            "Rôle du message\u{a0}: lire des valeurs, les modifier, répondre ou alerter.",
            "Función del mensaje: leer valores, cambiarlos, responder o alertar.",
            "Zweck der Nachricht: Werte lesen, ändern, antworten oder warnen.",
            "Назначение: прочитать значения, изменить их, ответить или предупредить.",
        ],
    ),
    (
        "snmp.request_id",
        [
            "Number that links an answer to its request.",
            "Numéro qui relie une réponse à sa demande.",
            "Número que une una respuesta con su petición.",
            "Nummer, die eine Antwort ihrer Anfrage zuordnet.",
            "Номер, связывающий ответ с запросом.",
        ],
    ),
    (
        "snmp.error_status",
        [
            "Problem met, or zero.",
            "Problème rencontré, ou zéro.",
            "Problema encontrado, o cero.",
            "Aufgetretenes Problem oder Null.",
            "Возникшая ошибка или ноль.",
        ],
    ),
    (
        "snmp.error_index",
        [
            "Position of the item that caused the problem.",
            "Position de l'élément qui pose problème.",
            "Posición del elemento que causó el problema.",
            "Position des Elements, das das Problem auslöste.",
            "Позиция элемента, вызвавшего ошибку.",
        ],
    ),
    (
        "snmp.item",
        [
            "One thing measured, with its value.",
            "Une chose mesurée, avec sa valeur.",
            "Una cosa medida, con su valor.",
            "Eine Messgröße mit ihrem Wert.",
            "Один измеряемый показатель и его значение.",
        ],
    ),
    (
        "snmp.name",
        [
            "Number that designates what is measured, from a worldwide list.",
            "Numéro qui désigne ce qui est mesuré, dans une liste mondiale.",
            "Número que designa lo que se mide, en una lista mundial.",
            "Nummer der Messgröße aus einer weltweiten Liste.",
            "Номер измеряемого показателя из всемирного списка.",
        ],
    ),
    (
        "snmp.value.int",
        [
            "Value as a number.",
            "Valeur sous forme de nombre.",
            "Valor numérico.",
            "Wert als Zahl.",
            "Значение в виде числа.",
        ],
    ),
    (
        "snmp.value.uint",
        [
            "Counter, level or duration.",
            "Compteur, niveau ou durée.",
            "Contador, nivel o duración.",
            "Zähler, Pegel oder Dauer.",
            "Счётчик, уровень или длительность.",
        ],
    ),
    (
        "snmp.value.text",
        [
            "Value as text, such as the name of a device.",
            "Valeur sous forme de texte, comme le nom d'un appareil.",
            "Valor de texto, como el nombre de un dispositivo.",
            "Wert als Text, etwa der Name eines Geräts.",
            "Значение в виде текста, например имя устройства.",
        ],
    ),
    (
        "snmp.value.ipv4",
        [
            "Value as an address.",
            "Valeur sous forme d'adresse.",
            "Valor en forma de dirección.",
            "Wert als Adresse.",
            "Значение в виде адреса.",
        ],
    ),
    (
        "snmp.value.oid",
        [
            "Value that designates another item.",
            "Valeur qui désigne un autre élément.",
            "Valor que designa otro elemento.",
            "Wert, der ein anderes Element bezeichnet.",
            "Значение, указывающее на другой элемент.",
        ],
    ),
    (
        "snmp.value.bytes",
        [
            "Value that is not text.",
            "Valeur qui n'est pas du texte.",
            "Valor que no es texto.",
            "Wert, der kein Text ist.",
            "Значение, которое не является текстом.",
        ],
    ),
    (
        "stp.version",
        [
            "Version of the protocol. The rapid version reacts faster to a change.",
            "Version du protocole. La version rapide réagit plus vite à un changement.",
            "Versión del protocolo. La versión rápida reacciona antes a un cambio.",
            "Protokollversion. Die schnelle Version reagiert rascher auf Änderungen.",
            "Версия протокола. Быстрая версия скорее реагирует на изменения.",
        ],
    ),
    (
        "stp.type",
        [
            "Regular message, or alert that the network changed.",
            "Message habituel, ou alerte de changement du réseau.",
            "Mensaje habitual o aviso de cambio en la red.",
            "Regelmäßige Nachricht oder Hinweis auf eine Netzänderung.",
            "Обычное сообщение или уведомление об изменении сети.",
        ],
    ),
    (
        "stp.flags",
        [
            "Options, including the state of the port.",
            "Options, dont l'état du port.",
            "Opciones, incluido el estado del puerto.",
            "Optionen, darunter der Zustand des Ports.",
            "Параметры, включая состояние порта.",
        ],
    ),
    (
        "stp.flags.tc",
        [
            "True if a link has just appeared or disappeared.",
            "Vrai si une liaison vient d'apparaître ou de disparaître.",
            "Verdadero si un enlace acaba de aparecer o desaparecer.",
            "Wahr, wenn eine Verbindung neu ist oder gerade wegfiel.",
            "Истина, если связь только что появилась или исчезла.",
        ],
    ),
    (
        "stp.root.prio",
        [
            "Priority of the central switch. The lowest wins.",
            "Priorité du switch central. La plus basse l'emporte.",
            "Prioridad del switch central. Gana la más baja.",
            "Priorität des zentralen Switches. Die niedrigste gewinnt.",
            "Приоритет центрального коммутатора. Побеждает наименьший.",
        ],
    ),
    (
        "stp.root.hw",
        [
            "Address of the switch chosen as the center of the network.",
            "Adresse du switch choisi comme centre du réseau.",
            "Dirección del switch elegido como centro de la red.",
            "Adresse des Switches, der als Mitte des Netzes gewählt wurde.",
            "Адрес коммутатора, выбранного центром сети.",
        ],
    ),
    (
        "stp.root.cost",
        [
            "Distance to the central switch. Zero means the sender is that switch.",
            "Distance jusqu'au switch central. Zéro signifie que l'émetteur est ce switch.",
            "Distancia hasta el switch central. Cero significa que el emisor es ese switch.",
            "Abstand zum zentralen Switch. Null heißt, der Absender ist es selbst.",
            "Расстояние до центрального коммутатора. Ноль — это сам отправитель.",
        ],
    ),
    (
        "stp.bridge.prio",
        [
            "Priority of the switch that sends the message.",
            "Priorité du switch qui envoie le message.",
            "Prioridad del switch que envía el mensaje.",
            "Priorität des sendenden Switches.",
            "Приоритет коммутатора-отправителя.",
        ],
    ),
    (
        "stp.bridge.hw",
        [
            "Address of the switch that sends the message.",
            "Adresse du switch qui envoie le message.",
            "Dirección del switch que envía el mensaje.",
            "Adresse des sendenden Switches.",
            "Адрес коммутатора-отправителя.",
        ],
    ),
    (
        "stp.port",
        [
            "Port the message left from.",
            "Port d'où est parti le message.",
            "Puerto por el que salió el mensaje.",
            "Port, über den die Nachricht gesendet wurde.",
            "Порт, через который отправлено сообщение.",
        ],
    ),
    (
        "stp.msg_age",
        [
            "Age of the information since the central switch.",
            "Âge de l'information depuis le switch central.",
            "Antigüedad de la información desde el switch central.",
            "Alter der Information seit dem zentralen Switch.",
            "Возраст сведений от центрального коммутатора.",
        ],
    ),
    (
        "stp.max_age",
        [
            "Age at which the information is forgotten.",
            "Âge à partir duquel l'information est oubliée.",
            "Antigüedad a partir de la cual se olvida la información.",
            "Alter, ab dem die Information verworfen wird.",
            "Возраст, после которого сведения забываются.",
        ],
    ),
    (
        "stp.hello",
        [
            "Time between two messages.",
            "Temps entre deux messages.",
            "Tiempo entre dos mensajes.",
            "Zeit zwischen zwei Nachrichten.",
            "Время между двумя сообщениями.",
        ],
    ),
    (
        "stp.forward",
        [
            "Wait before a port starts to carry traffic.",
            "Attente avant qu'un port transmette du trafic.",
            "Espera antes de que un puerto transmita tráfico.",
            "Wartezeit, bevor ein Port Daten weiterleitet.",
            "Ожидание перед тем, как порт начнёт передавать данные.",
        ],
    ),
    (
        "llc.dsap",
        [
            "Service that must receive the content.",
            "Service qui doit recevoir le contenu.",
            "Servicio que debe recibir el contenido.",
            "Dienst, der den Inhalt erhalten soll.",
            "Служба, которой предназначено содержимое.",
        ],
    ),
    (
        "llc.ssap",
        [
            "Service that sends the content.",
            "Service qui envoie le contenu.",
            "Servicio que envía el contenido.",
            "Dienst, der den Inhalt sendet.",
            "Служба, отправившая содержимое.",
        ],
    ),
    (
        "llc.control",
        [
            "Kind of frame. 3 means a frame on its own, without connection.",
            "Type de trame. 3 désigne une trame isolée, sans connexion.",
            "Tipo de trama. 3 indica una trama aislada, sin conexión.",
            "Art des Frames. 3 steht für einen einzelnen Frame ohne Verbindung.",
            "Вид кадра. 3 — отдельный кадр без соединения.",
        ],
    ),
    (
        "llc.oui",
        [
            "Organization that defines the type below. Zero means the usual types.",
            "Organisation qui définit le type ci-dessous. Zéro désigne les types habituels.",
            "Organización que define el tipo siguiente. Cero indica los tipos habituales.",
            "Organisation, die den folgenden Typ festlegt. Null steht für die üblichen Typen.",
            "Организация, определяющая следующий тип. Ноль — обычные типы.",
        ],
    ),
    (
        "llc.type",
        [
            "Protocol carried.",
            "Protocole transporté.",
            "Protocolo transportado.",
            "Enthaltenes Protokoll.",
            "Передаваемый протокол.",
        ],
    ),
];
