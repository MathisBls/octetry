//! Application layer.

use super::Entry;

pub(super) static ENTRIES: &[Entry] = &[
    // DNS
    (
        "dns.id",
        [
            "Number that matches an answer with its question.",
            "Numéro qui associe une réponse à sa question.",
            "Número que asocia una respuesta con su pregunta.",
            "Nummer, die eine Antwort ihrer Frage zuordnet.",
            "Номер, который связывает ответ с его запросом.",
        ],
    ),
    (
        "dns.length",
        [
            "Size of the DNS message, present only over TCP.",
            "Taille du message DNS, présente uniquement en TCP.",
            "Tamaño del mensaje DNS, presente solo sobre TCP.",
            "Größe der DNS-Nachricht, nur bei TCP vorhanden.",
            "Размер сообщения DNS, присутствует только при передаче по TCP.",
        ],
    ),
    (
        "dns.flags",
        [
            "Bits that describe the message: question or answer, result, options.",
            "Bits qui décrivent le message\u{a0}: question ou réponse, résultat, options.",
            "Bits que describen el mensaje: pregunta o respuesta, resultado, opciones.",
            "Bits, die die Nachricht beschreiben: Frage oder Antwort, Ergebnis, Optionen.",
            "Биты, описывающие сообщение: запрос или ответ, результат, параметры.",
        ],
    ),
    (
        "dns.flags.response",
        [
            "Says whether the message is a question (0) or an answer (1).",
            "Indique si le message est une question (0) ou une réponse (1).",
            "Indica si el mensaje es una pregunta (0) o una respuesta (1).",
            "Gibt an, ob die Nachricht eine Frage (0) oder eine Antwort (1) ist.",
            "Показывает, является ли сообщение запросом (0) или ответом (1).",
        ],
    ),
    (
        "dns.flags.opcode",
        [
            "Kind of operation; 0 is an ordinary lookup.",
            "Type d'opération\u{a0}; 0 correspond à une recherche ordinaire.",
            "Tipo de operación; 0 es una búsqueda ordinaria.",
            "Art der Operation; 0 ist eine gewöhnliche Abfrage.",
            "Вид операции; 0 означает обычный поиск.",
        ],
    ),
    (
        "dns.flags.authoritative",
        [
            "The answer comes from a server in charge of the domain, not from a cache.",
            "La réponse vient d'un serveur responsable du domaine, et non d'un cache.",
            "La respuesta viene de un servidor responsable del dominio, no de una caché.",
            "Die Antwort stammt von einem für die Domain zuständigen Server, nicht aus einem Cache.",
            "Ответ пришёл от сервера, отвечающего за домен, а не из кэша.",
        ],
    ),
    (
        "dns.flags.truncated",
        [
            "The answer was too large for UDP; the client normally asks again over TCP.",
            "La réponse était trop grande pour UDP\u{a0}; le client repose normalement la question en TCP.",
            "La respuesta era demasiado grande para UDP; normalmente el cliente vuelve a preguntar por TCP.",
            "Die Antwort war zu groß für UDP; normalerweise fragt der Client über TCP erneut.",
            "Ответ не поместился в UDP; обычно клиент повторяет запрос по TCP.",
        ],
    ),
    (
        "dns.flags.recdesired",
        [
            "The client asks the server to do the whole search on its behalf.",
            "Le client demande au serveur de faire toute la recherche à sa place.",
            "El cliente pide al servidor que haga toda la búsqueda en su lugar.",
            "Der Client bittet den Server, die ganze Suche für ihn zu übernehmen.",
            "Клиент просит сервер выполнить весь поиск за него.",
        ],
    ),
    (
        "dns.flags.recavail",
        [
            "The server accepts to do the whole search for its clients.",
            "Le serveur accepte de faire toute la recherche pour ses clients.",
            "El servidor acepta hacer toda la búsqueda para sus clientes.",
            "Der Server ist bereit, die ganze Suche für seine Clients zu übernehmen.",
            "Сервер готов выполнять весь поиск за своих клиентов.",
        ],
    ),
    (
        "dns.flags.z",
        [
            "Reserved bit that should be 0.",
            "Bit réservé, qui devrait valoir 0.",
            "Bit reservado que debería valer 0.",
            "Reserviertes Bit, das 0 sein sollte.",
            "Зарезервированный бит, который должен быть равен 0.",
        ],
    ),
    (
        "dns.flags.authenticated",
        [
            "The server states that it checked the signatures of the data (DNSSEC).",
            "Le serveur affirme avoir vérifié les signatures des données (DNSSEC).",
            "El servidor afirma que comprobó las firmas de los datos (DNSSEC).",
            "Der Server gibt an, die Signaturen der Daten geprüft zu haben (DNSSEC).",
            "Сервер утверждает, что проверил подписи данных (DNSSEC).",
        ],
    ),
    (
        "dns.flags.checkdisable",
        [
            "The client accepts data whose signatures were not checked (DNSSEC).",
            "Le client accepte des données dont les signatures n'ont pas été vérifiées (DNSSEC).",
            "El cliente acepta datos cuyas firmas no se han comprobado (DNSSEC).",
            "Der Client akzeptiert Daten, deren Signaturen nicht geprüft wurden (DNSSEC).",
            "Клиент принимает данные, подписи которых не проверены (DNSSEC).",
        ],
    ),
    (
        "dns.flags.rcode",
        [
            "Result of the lookup: 0 for success, 3 when the name does not exist, 2 when the server failed.",
            "Résultat de la recherche\u{a0}: 0 en cas de succès, 3 si le nom n'existe pas, 2 si le serveur a échoué.",
            "Resultado de la búsqueda: 0 si hubo éxito, 3 si el nombre no existe, 2 si el servidor falló.",
            "Ergebnis der Abfrage: 0 bei Erfolg, 3 wenn der Name nicht existiert, 2 bei einem Fehler des Servers.",
            "Результат поиска: 0 — успех, 3 — имя не существует, 2 — сбой на сервере.",
        ],
    ),
    (
        "dns.rcode.extended",
        [
            "Complete result of the lookup, header and EDNS extension combined; it replaces the code of the header, for example 16 for an unsupported version or 23 for a cookie to renew.",
            "Résultat complet de la recherche, en-tête et extension EDNS réunis\u{a0}; il remplace le code de l'en-tête, par exemple 16 pour une version non prise en charge ou 23 pour un cookie à renouveler.",
            "Resultado completo de la búsqueda, con la cabecera y la extensión EDNS combinadas; sustituye al código de la cabecera, por ejemplo 16 para una versión no admitida o 23 para una cookie que hay que renovar.",
            "Vollständiges Ergebnis der Abfrage aus Header und EDNS-Erweiterung zusammen; es ersetzt den Code des Headers, zum Beispiel 16 für eine nicht unterstützte Version oder 23 für ein Cookie, das erneuert werden muss.",
            "Полный результат поиска, собранный из заголовка и расширения EDNS; он заменяет код из заголовка, например 16 — версия не поддерживается, 23 — нужно обновить cookie.",
        ],
    ),
    (
        "dns.count.queries",
        [
            "Number of questions in the message, almost always 1.",
            "Nombre de questions du message, presque toujours 1.",
            "Número de preguntas del mensaje, casi siempre 1.",
            "Anzahl der Fragen in der Nachricht, fast immer 1.",
            "Число вопросов в сообщении, почти всегда 1.",
        ],
    ),
    (
        "dns.count.answers",
        [
            "Number of records that answer the question; 0 means that nothing of this type was found.",
            "Nombre d'enregistrements qui répondent à la question\u{a0}; 0 signifie que rien de ce type n'a été trouvé.",
            "Número de registros que responden a la pregunta; 0 significa que no se encontró nada de este tipo.",
            "Anzahl der Einträge, die die Frage beantworten; 0 bedeutet, dass nichts von diesem Typ gefunden wurde.",
            "Число записей, отвечающих на вопрос; 0 означает, что ничего такого типа не найдено.",
        ],
    ),
    (
        "dns.count.auth_rr",
        [
            "Number of records that name the servers in charge of the domain.",
            "Nombre d'enregistrements qui désignent les serveurs responsables du domaine.",
            "Número de registros que indican los servidores responsables del dominio.",
            "Anzahl der Einträge, die die zuständigen Server der Domain nennen.",
            "Число записей, называющих серверы, которые отвечают за домен.",
        ],
    ),
    (
        "dns.count.add_rr",
        [
            "Number of extra records, for example the addresses of the servers named.",
            "Nombre d'enregistrements complémentaires, par exemple les adresses des serveurs cités.",
            "Número de registros adicionales, por ejemplo las direcciones de los servidores citados.",
            "Anzahl der zusätzlichen Einträge, zum Beispiel die Adressen der genannten Server.",
            "Число дополнительных записей, например с адресами названных серверов.",
        ],
    ),
    (
        "dns.qry",
        [
            "Question asked.",
            "Question posée.",
            "Pregunta planteada.",
            "Gestellte Frage.",
            "Заданный вопрос.",
        ],
    ),
    (
        "dns.qry.name",
        [
            "Name being looked up; it often tells which site or service a program wants to reach.",
            "Nom recherché\u{a0}; il indique souvent quel site ou service un programme veut joindre.",
            "Nombre buscado; a menudo revela qué sitio o servicio quiere alcanzar un programa.",
            "Gesuchter Name; er verrät oft, welche Website oder welchen Dienst ein Programm erreichen will.",
            "Искомое имя; часто по нему видно, к какому сайту или сервису хочет обратиться программа.",
        ],
    ),
    (
        "dns.qry.type",
        [
            "Kind of information asked for: A for an IPv4 address, AAAA for IPv6, MX for mail servers.",
            "Type d'information demandée\u{a0}: A pour une adresse IPv4, AAAA pour IPv6, MX pour les serveurs de messagerie.",
            "Tipo de información solicitada: A para una dirección IPv4, AAAA para IPv6, MX para los servidores de correo.",
            "Art der gewünschten Information: A für eine IPv4-Adresse, AAAA für IPv6, MX für Mailserver.",
            "Вид запрошенных сведений: A — адрес IPv4, AAAA — адрес IPv6, MX — почтовые серверы.",
        ],
    ),
    (
        "dns.qry.class",
        [
            "Family of the question; IN (Internet) in practice.",
            "Famille de la question\u{a0}; en pratique IN (Internet).",
            "Familia de la pregunta; en la práctica, IN (Internet).",
            "Klasse der Frage; in der Praxis IN (Internet).",
            "Класс вопроса; на практике это IN (Интернет).",
        ],
    ),
    (
        "dns.qry.qu",
        [
            "In multicast DNS, asks for an answer sent to the asker only.",
            "En DNS multicast, demande une réponse envoyée au seul demandeur.",
            "En DNS multicast, pide que la respuesta se envíe solo a quien pregunta.",
            "Bittet bei Multicast-DNS um eine Antwort, die nur an den Fragenden geht.",
            "В многоадресном DNS просит отправить ответ только тому, кто спросил.",
        ],
    ),
    (
        "dns.resp",
        [
            "Record found in the message.",
            "Enregistrement présent dans le message.",
            "Registro encontrado en el mensaje.",
            "Eintrag, der in der Nachricht steht.",
            "Запись, найденная в сообщении.",
        ],
    ),
    (
        "dns.resp.name",
        [
            "Name the record is about.",
            "Nom concerné par l'enregistrement.",
            "Nombre al que se refiere el registro.",
            "Name, auf den sich der Eintrag bezieht.",
            "Имя, к которому относится запись.",
        ],
    ),
    (
        "dns.resp.type",
        [
            "Kind of information in the record, for example A for an IPv4 address.",
            "Type d'information de l'enregistrement, par exemple A pour une adresse IPv4.",
            "Tipo de información del registro, por ejemplo A para una dirección IPv4.",
            "Art der Information im Eintrag, zum Beispiel A für eine IPv4-Adresse.",
            "Вид сведений в записи, например A для адреса IPv4.",
        ],
    ),
    (
        "dns.resp.class",
        [
            "Family of the record; IN (Internet) in practice.",
            "Famille de l'enregistrement\u{a0}; en pratique IN (Internet).",
            "Familia del registro; en la práctica, IN (Internet).",
            "Klasse des Eintrags; in der Praxis IN (Internet).",
            "Класс записи; на практике это IN (Интернет).",
        ],
    ),
    (
        "dns.resp.cache_flush",
        [
            "In multicast DNS, asks to replace what was remembered for this name.",
            "En DNS multicast, demande de remplacer ce qui était mémorisé pour ce nom.",
            "En DNS multicast, pide sustituir lo que se recordaba para este nombre.",
            "Bittet bei Multicast-DNS darum, das bisher zu diesem Namen Gemerkte zu ersetzen.",
            "В многоадресном DNS просит заменить то, что было запомнено для этого имени.",
        ],
    ),
    (
        "dns.resp.ttl",
        [
            "Number of seconds the answer may be remembered; a long one delays the effect of a change.",
            "Nombre de secondes pendant lesquelles la réponse peut être mémorisée\u{a0}; une longue durée retarde l'effet d'un changement.",
            "Número de segundos durante los que se puede recordar la respuesta; si es largo, retrasa el efecto de un cambio.",
            "Anzahl der Sekunden, die die Antwort gemerkt werden darf; bei einem hohen Wert wirkt eine Änderung erst später.",
            "Сколько секунд можно помнить ответ; при большом значении изменения вступают в силу позже.",
        ],
    ),
    (
        "dns.resp.len",
        [
            "Length of the record data in bytes.",
            "Longueur des données de l'enregistrement en octets.",
            "Longitud de los datos del registro en bytes.",
            "Länge der Daten des Eintrags in Bytes.",
            "Длина данных записи в байтах.",
        ],
    ),
    (
        "dns.data",
        [
            "Record data that octetry does not decode.",
            "Données de l'enregistrement qu'octetry ne décode pas.",
            "Datos del registro que octetry no decodifica.",
            "Daten des Eintrags, die octetry nicht dekodiert.",
            "Данные записи, которые octetry не декодирует.",
        ],
    ),
    (
        "dns.a",
        [
            "IPv4 address found for the name.",
            "Adresse IPv4 trouvée pour le nom.",
            "Dirección IPv4 encontrada para el nombre.",
            "Zum Namen gefundene IPv4-Adresse.",
            "Адрес IPv4, найденный для имени.",
        ],
    ),
    (
        "dns.aaaa",
        [
            "IPv6 address found for the name.",
            "Adresse IPv6 trouvée pour le nom.",
            "Dirección IPv6 encontrada para el nombre.",
            "Zum Namen gefundene IPv6-Adresse.",
            "Адрес IPv6, найденный для имени.",
        ],
    ),
    (
        "dns.cname",
        [
            "The name is an alias of this other name, common with content delivery networks.",
            "Le nom est un alias de cet autre nom, ce qui est courant avec les réseaux de diffusion de contenu (CDN).",
            "El nombre es un alias de este otro nombre, algo habitual en las redes de distribución de contenido (CDN).",
            "Der Name ist ein Alias für diesen anderen Namen, wie es bei Content-Delivery-Netzwerken (CDN) üblich ist.",
            "Имя является псевдонимом этого другого имени, что обычно для сетей доставки контента (CDN).",
        ],
    ),
    (
        "dns.ns",
        [
            "Server in charge of the domain.",
            "Serveur responsable du domaine.",
            "Servidor responsable del dominio.",
            "Für die Domain zuständiger Server.",
            "Сервер, отвечающий за домен.",
        ],
    ),
    (
        "dns.ptr.domain_name",
        [
            "Name that corresponds to an address (reverse lookup), or service announced on the local network.",
            "Nom qui correspond à une adresse (recherche inverse), ou service annoncé sur le réseau local.",
            "Nombre que corresponde a una dirección (búsqueda inversa), o servicio anunciado en la red local.",
            "Name, der zu einer Adresse gehört (Rückwärtsauflösung), oder im lokalen Netz angekündigter Dienst.",
            "Имя, соответствующее адресу (обратный поиск), или сервис, объявленный в локальной сети.",
        ],
    ),
    (
        "dns.mx.preference",
        [
            "Order in which mail servers should be tried, lowest first.",
            "Ordre dans lequel essayer les serveurs de messagerie, le plus petit d'abord.",
            "Orden en que se deben probar los servidores de correo, empezando por el valor más bajo.",
            "Reihenfolge, in der die Mailserver versucht werden sollen, der kleinste Wert zuerst.",
            "Порядок, в котором следует пробовать почтовые серверы, начиная с наименьшего значения.",
        ],
    ),
    (
        "dns.mx.mail_exchange",
        [
            "Server that receives the mail of the domain.",
            "Serveur qui reçoit les courriels du domaine.",
            "Servidor que recibe el correo del dominio.",
            "Server, der die E-Mails der Domain empfängt.",
            "Сервер, который принимает почту домена.",
        ],
    ),
    (
        "dns.txt",
        [
            "Free text attached to the name, often used to prove who owns a domain or to fight spam.",
            "Texte libre associé au nom, souvent utilisé pour prouver la propriété d'un domaine ou lutter contre le spam.",
            "Texto libre asociado al nombre, usado a menudo para demostrar quién es el dueño de un dominio o para combatir el spam.",
            "Freier Text zum Namen, oft verwendet, um den Besitz einer Domain nachzuweisen oder Spam zu bekämpfen.",
            "Произвольный текст, связанный с именем; часто служит для подтверждения прав на домен или борьбы со спамом.",
        ],
    ),
    (
        "dns.txt.length",
        [
            "Length of the text in bytes.",
            "Longueur du texte en octets.",
            "Longitud del texto en bytes.",
            "Länge des Textes in Bytes.",
            "Длина текста в байтах.",
        ],
    ),
    (
        "dns.soa.mname",
        [
            "Main server of the domain.",
            "Serveur principal du domaine.",
            "Servidor principal del dominio.",
            "Hauptserver der Domain.",
            "Главный сервер домена.",
        ],
    ),
    (
        "dns.soa.rname",
        [
            "Mail address of the administrator, with a dot in place of the @ sign.",
            "Adresse de courriel de l'administrateur, avec un point à la place de l'arobase.",
            "Dirección de correo del administrador, con un punto en lugar de la arroba.",
            "E-Mail-Adresse des Administrators, mit einem Punkt anstelle des @-Zeichens.",
            "Почтовый адрес администратора, где вместо знака @ стоит точка.",
        ],
    ),
    (
        "dns.soa.serial_number",
        [
            "Version of the domain data; it grows with each change.",
            "Version des données du domaine\u{a0}; elle augmente à chaque modification.",
            "Versión de los datos del dominio; aumenta con cada cambio.",
            "Version der Domaindaten; sie steigt mit jeder Änderung.",
            "Версия данных домена; она растёт при каждом изменении.",
        ],
    ),
    (
        "dns.soa.refresh_interval",
        [
            "Number of seconds between two checks by the secondary servers.",
            "Nombre de secondes entre deux vérifications par les serveurs secondaires.",
            "Número de segundos entre dos comprobaciones de los servidores secundarios.",
            "Anzahl der Sekunden zwischen zwei Prüfungen durch die sekundären Server.",
            "Число секунд между двумя проверками со стороны вторичных серверов.",
        ],
    ),
    (
        "dns.soa.retry_interval",
        [
            "Number of seconds before a secondary server tries again after a failure.",
            "Nombre de secondes avant qu'un serveur secondaire réessaie après un échec.",
            "Número de segundos antes de que un servidor secundario lo intente de nuevo tras un fallo.",
            "Anzahl der Sekunden, bis ein sekundärer Server es nach einem Fehler erneut versucht.",
            "Число секунд, через которое вторичный сервер повторяет попытку после сбоя.",
        ],
    ),
    (
        "dns.soa.expire_limit",
        [
            "Number of seconds after which a secondary server stops answering if the main one is silent.",
            "Nombre de secondes après lequel un serveur secondaire cesse de répondre si le principal reste muet.",
            "Número de segundos tras los que un servidor secundario deja de responder si el principal no da señales.",
            "Anzahl der Sekunden, nach denen ein sekundärer Server nicht mehr antwortet, wenn der Hauptserver schweigt.",
            "Число секунд, после которого вторичный сервер перестаёт отвечать, если главный молчит.",
        ],
    ),
    (
        "dns.soa.mininum_ttl",
        [
            "Number of seconds during which \"this name does not exist\" may be remembered.",
            "Nombre de secondes pendant lesquelles l'absence d'un nom peut être mémorisée.",
            "Número de segundos durante los que se puede recordar que un nombre no existe.",
            "Anzahl der Sekunden, die man sich merken darf, dass ein Name nicht existiert.",
            "Сколько секунд можно помнить, что имя не существует.",
        ],
    ),
    (
        "dns.soa.minimum_ttl",
        [
            "Number of seconds during which \"this name does not exist\" may be remembered.",
            "Nombre de secondes pendant lesquelles l'absence d'un nom peut être mémorisée.",
            "Número de segundos durante los que se puede recordar que un nombre no existe.",
            "Anzahl der Sekunden, die man sich merken darf, dass ein Name nicht existiert.",
            "Сколько секунд можно помнить, что имя не существует.",
        ],
    ),
    (
        "dns.srv.priority",
        [
            "Order in which the servers of the service should be tried, lowest first.",
            "Ordre dans lequel essayer les serveurs du service, le plus petit d'abord.",
            "Orden en que se deben probar los servidores del servicio, empezando por el valor más bajo.",
            "Reihenfolge, in der die Server des Dienstes versucht werden sollen, der kleinste Wert zuerst.",
            "Порядок, в котором следует пробовать серверы сервиса, начиная с наименьшего значения.",
        ],
    ),
    (
        "dns.srv.weight",
        [
            "Share of the clients that each server of equal priority should receive.",
            "Part des clients que doit recevoir chaque serveur de même priorité.",
            "Parte de los clientes que debe recibir cada servidor de igual prioridad.",
            "Anteil der Clients, den jeder Server gleicher Priorität erhalten soll.",
            "Доля клиентов, которая должна приходиться на каждый сервер с одинаковым приоритетом.",
        ],
    ),
    (
        "dns.srv.port",
        [
            "Port on which the service listens.",
            "Port sur lequel le service écoute.",
            "Puerto en el que escucha el servicio.",
            "Port, auf dem der Dienst lauscht.",
            "Порт, на котором сервис принимает подключения.",
        ],
    ),
    (
        "dns.srv.target",
        [
            "Machine that provides the service.",
            "Machine qui fournit le service.",
            "Máquina que presta el servicio.",
            "Rechner, der den Dienst bereitstellt.",
            "Машина, которая предоставляет сервис.",
        ],
    ),
    (
        "dns.rr.udp_payload_size",
        [
            "Largest UDP answer the sender accepts.",
            "Plus grande réponse UDP acceptée par l'émetteur.",
            "Mayor respuesta UDP que acepta el emisor.",
            "Größte UDP-Antwort, die der Absender akzeptiert.",
            "Наибольший ответ по UDP, который принимает отправитель.",
        ],
    ),
    (
        "dns.resp.edns0_version",
        [
            "Version of the EDNS extension, which adds options to DNS.",
            "Version de l'extension EDNS, qui ajoute des options au DNS.",
            "Versión de la extensión EDNS, que añade opciones a DNS.",
            "Version der Erweiterung EDNS, die DNS um Optionen ergänzt.",
            "Версия расширения EDNS, которое добавляет в DNS новые параметры.",
        ],
    ),
    (
        "dns.resp.ext_rcode",
        [
            "High bits of the result code, added by the EDNS extension.",
            "Bits de poids fort du code de résultat, ajoutés par l'extension EDNS.",
            "Bits altos del código de resultado, añadidos por la extensión EDNS.",
            "Höherwertige Bits des Ergebniscodes, von der Erweiterung EDNS hinzugefügt.",
            "Старшие биты кода результата, добавленные расширением EDNS.",
        ],
    ),
    (
        "dns.resp.z",
        [
            "Flags of the EDNS extension.",
            "Drapeaux de l'extension EDNS.",
            "Indicadores de la extensión EDNS.",
            "Flags der Erweiterung EDNS.",
            "Флаги расширения EDNS.",
        ],
    ),
    (
        "dns.resp.z.do",
        [
            "The client accepts signed answers (DNSSEC).",
            "Le client accepte les réponses signées (DNSSEC).",
            "El cliente acepta respuestas firmadas (DNSSEC).",
            "Der Client akzeptiert signierte Antworten (DNSSEC).",
            "Клиент принимает подписанные ответы (DNSSEC).",
        ],
    ),
    (
        "dns.svcb.priority",
        [
            "Order in which the ways to reach the service should be tried.",
            "Ordre dans lequel essayer les moyens de joindre le service.",
            "Orden en que se deben probar las formas de llegar al servicio.",
            "Reihenfolge, in der die Wege zum Dienst versucht werden sollen.",
            "Порядок, в котором следует пробовать способы подключения к сервису.",
        ],
    ),
    (
        "dns.svcb.target",
        [
            "Machine that provides the service.",
            "Machine qui fournit le service.",
            "Máquina que presta el servicio.",
            "Rechner, der den Dienst bereitstellt.",
            "Машина, которая предоставляет сервис.",
        ],
    ),
    (
        "dns.message",
        [
            "One DNS message; a TCP segment may hold several.",
            "Un message DNS\u{a0}; un segment TCP peut en contenir plusieurs.",
            "Un mensaje DNS; un segmento TCP puede contener varios.",
            "Eine DNS-Nachricht; ein TCP-Segment kann mehrere enthalten.",
            "Одно сообщение DNS; в сегменте TCP их может быть несколько.",
        ],
    ),
    (
        "dns.queries",
        [
            "Questions asked in the message.",
            "Questions posées dans le message.",
            "Preguntas planteadas en el mensaje.",
            "In der Nachricht gestellte Fragen.",
            "Вопросы, заданные в сообщении.",
        ],
    ),
    (
        "dns.answers",
        [
            "Records that answer the question.",
            "Enregistrements qui répondent à la question.",
            "Registros que responden a la pregunta.",
            "Einträge, die die Frage beantworten.",
            "Записи, отвечающие на вопрос.",
        ],
    ),
    (
        "dns.authorities",
        [
            "Records that name the servers in charge of the domain.",
            "Enregistrements qui désignent les serveurs responsables du domaine.",
            "Registros que indican los servidores responsables del dominio.",
            "Einträge, die die zuständigen Server der Domain nennen.",
            "Записи, называющие серверы, которые отвечают за домен.",
        ],
    ),
    (
        "dns.additionals",
        [
            "Extra records given to save another question.",
            "Enregistrements fournis en plus, pour éviter une autre question.",
            "Registros adicionales que se dan para ahorrar otra pregunta.",
            "Zusätzliche Einträge, die eine weitere Frage ersparen sollen.",
            "Дополнительные записи, которые избавляют от ещё одного запроса.",
        ],
    ),
    (
        "dns.dname",
        [
            "Everything below the name is found under this other name.",
            "Tout ce qui se trouve sous le nom est à chercher sous cet autre nom.",
            "Todo lo que está por debajo del nombre se encuentra bajo este otro nombre.",
            "Alles unterhalb des Namens ist unter diesem anderen Namen zu finden.",
            "Всё, что находится ниже этого имени, нужно искать под другим, указанным здесь.",
        ],
    ),
    (
        "dns.opt",
        [
            "One option of the EDNS extension.",
            "Une option de l'extension EDNS.",
            "Una opción de la extensión EDNS.",
            "Eine Option der Erweiterung EDNS.",
            "Один из параметров расширения EDNS.",
        ],
    ),
    (
        "dns.opt.code",
        [
            "Number that identifies the EDNS option.",
            "Numéro qui identifie l'option EDNS.",
            "Número que identifica la opción EDNS.",
            "Nummer, die die EDNS-Option bezeichnet.",
            "Номер, обозначающий параметр EDNS.",
        ],
    ),
    (
        "dns.opt.len",
        [
            "Length of the EDNS option in bytes.",
            "Longueur de l'option EDNS en octets.",
            "Longitud de la opción EDNS en bytes.",
            "Länge der EDNS-Option in Bytes.",
            "Длина параметра EDNS в байтах.",
        ],
    ),
    (
        "dns.opt.data",
        [
            "Content of the EDNS option, not decoded.",
            "Contenu de l'option EDNS, non décodé.",
            "Contenido de la opción EDNS, sin decodificar.",
            "Inhalt der EDNS-Option, nicht dekodiert.",
            "Содержимое параметра EDNS, не декодировано.",
        ],
    ),
    (
        "dns.svcb.svcpriority",
        [
            "Order in which the ways to reach the service should be tried; 0 marks an alias.",
            "Ordre dans lequel essayer les moyens de joindre le service\u{a0}; 0 désigne un alias.",
            "Orden en que se deben probar las formas de llegar al servicio; 0 indica un alias.",
            "Reihenfolge, in der die Wege zum Dienst versucht werden sollen; 0 steht für einen Alias.",
            "Порядок, в котором следует пробовать способы подключения к сервису; 0 обозначает псевдоним.",
        ],
    ),
    (
        "dns.svcb.targetname",
        [
            "Machine that provides the service; a lone dot means the name itself.",
            "Machine qui fournit le service\u{a0}; un simple point désigne le nom lui-même.",
            "Máquina que presta el servicio; un punto solo designa el propio nombre.",
            "Rechner, der den Dienst bereitstellt; ein einzelner Punkt steht für den Namen selbst.",
            "Машина, которая предоставляет сервис; одиночная точка означает само имя.",
        ],
    ),
    (
        "dns.svcb.svcparam",
        [
            "One detail on how to connect to the service.",
            "Une précision sur la façon de se connecter au service.",
            "Un detalle sobre cómo conectarse al servicio.",
            "Eine Angabe dazu, wie man sich mit dem Dienst verbindet.",
            "Одна из подробностей о том, как подключиться к сервису.",
        ],
    ),
    (
        "dns.svcb.svcparam.key",
        [
            "Kind of detail given.",
            "Type de précision donnée.",
            "Tipo de detalle indicado.",
            "Art der gemachten Angabe.",
            "Вид указанной подробности.",
        ],
    ),
    (
        "dns.svcb.svcparam.length",
        [
            "Length of the detail in bytes.",
            "Longueur de la précision en octets.",
            "Longitud del detalle en bytes.",
            "Länge der Angabe in Bytes.",
            "Длина этих сведений в байтах.",
        ],
    ),
    (
        "dns.svcb.svcparam.value",
        [
            "Content of the detail, not decoded.",
            "Contenu de la précision, non décodé.",
            "Contenido del detalle, sin decodificar.",
            "Inhalt der Angabe, nicht dekodiert.",
            "Содержимое этих сведений, не декодировано.",
        ],
    ),
    (
        "dns.svcb.svcparam.alpn",
        [
            "Protocol the service speaks, for example h3 for HTTP/3.",
            "Protocole parlé par le service, par exemple h3 pour HTTP/3.",
            "Protocolo que habla el servicio, por ejemplo h3 para HTTP/3.",
            "Protokoll, das der Dienst spricht, zum Beispiel h3 für HTTP/3.",
            "Протокол, на котором работает сервис, например h3 для HTTP/3.",
        ],
    ),
    (
        "dns.svcb.svcparam.port",
        [
            "Port to use for the service.",
            "Port à utiliser pour le service.",
            "Puerto que hay que usar para el servicio.",
            "Port, der für den Dienst zu verwenden ist.",
            "Порт, который нужно использовать для сервиса.",
        ],
    ),
    (
        "dns.svcb.svcparam.ipv4hint.ip",
        [
            "IPv4 address suggested to connect without waiting for another lookup.",
            "Adresse IPv4 suggérée pour se connecter sans attendre une autre recherche.",
            "Dirección IPv4 sugerida para conectarse sin esperar otra búsqueda.",
            "Vorgeschlagene IPv4-Adresse, um sich ohne Warten auf eine weitere Abfrage zu verbinden.",
            "Адрес IPv4, предложенный для подключения без ожидания ещё одного поиска.",
        ],
    ),
    (
        "dns.svcb.svcparam.ipv6hint.ip",
        [
            "IPv6 address suggested to connect without waiting for another lookup.",
            "Adresse IPv6 suggérée pour se connecter sans attendre une autre recherche.",
            "Dirección IPv6 sugerida para conectarse sin esperar otra búsqueda.",
            "Vorgeschlagene IPv6-Adresse, um sich ohne Warten auf eine weitere Abfrage zu verbinden.",
            "Адрес IPv6, предложенный для подключения без ожидания ещё одного поиска.",
        ],
    ),
    // DHCP
    (
        "dhcp.type",
        [
            "Says whether the message goes from client to server (1) or from server to client (2).",
            "Indique si le message va du client au serveur (1) ou du serveur au client (2).",
            "Indica si el mensaje va del cliente al servidor (1) o del servidor al cliente (2).",
            "Gibt an, ob die Nachricht vom Client zum Server (1) oder vom Server zum Client (2) geht.",
            "Показывает, идёт ли сообщение от клиента к серверу (1) или от сервера к клиенту (2).",
        ],
    ),
    (
        "dhcp.hw.type",
        [
            "Kind of network card; 1 means Ethernet.",
            "Type de carte réseau\u{a0}; 1 correspond à Ethernet.",
            "Tipo de tarjeta de red; 1 significa Ethernet.",
            "Art der Netzwerkkarte; 1 bedeutet Ethernet.",
            "Вид сетевой карты; 1 означает Ethernet.",
        ],
    ),
    (
        "dhcp.hw.len",
        [
            "Length of the hardware address in bytes; 6 for a MAC address.",
            "Longueur de l'adresse matérielle en octets\u{a0}; 6 pour une adresse MAC.",
            "Longitud de la dirección de hardware en bytes; 6 para una dirección MAC.",
            "Länge der Hardwareadresse in Bytes; 6 bei einer MAC-Adresse.",
            "Длина аппаратного адреса в байтах; 6 для MAC-адреса.",
        ],
    ),
    (
        "dhcp.hops",
        [
            "Number of relays crossed between the client and the server.",
            "Nombre de relais traversés entre le client et le serveur.",
            "Número de relés atravesados entre el cliente y el servidor.",
            "Anzahl der Relays zwischen Client und Server, die durchlaufen wurden.",
            "Число ретрансляторов, пройденных между клиентом и сервером.",
        ],
    ),
    (
        "dhcp.id",
        [
            "Number that links the messages of one address request.",
            "Numéro qui relie les messages d'une même demande d'adresse.",
            "Número que relaciona los mensajes de una misma solicitud de dirección.",
            "Nummer, die die Nachrichten einer Adressanfrage verbindet.",
            "Номер, который связывает сообщения одного запроса адреса.",
        ],
    ),
    (
        "dhcp.secs",
        [
            "Seconds since the client began asking; a large value means it struggles to get an address.",
            "Secondes écoulées depuis le début de la demande\u{a0}; une grande valeur montre que le client peine à obtenir une adresse.",
            "Segundos desde que el cliente empezó a pedir; un valor alto significa que le cuesta obtener una dirección.",
            "Sekunden, seit der Client zu fragen begann; ein hoher Wert bedeutet, dass er nur mühsam eine Adresse bekommt.",
            "Сколько секунд прошло с начала запроса; большое значение означает, что клиенту трудно получить адрес.",
        ],
    ),
    (
        "dhcp.flags",
        [
            "Bits that say how the server should answer.",
            "Bits qui indiquent comment le serveur doit répondre.",
            "Bits que indican cómo debe responder el servidor.",
            "Bits, die angeben, wie der Server antworten soll.",
            "Биты, которые указывают, как сервер должен ответить.",
        ],
    ),
    (
        "dhcp.flags.bc",
        [
            "The client asks for an answer sent to the whole local network, because it has no address yet.",
            "Le client demande une réponse envoyée à tout le réseau local, car il n'a pas encore d'adresse.",
            "El cliente pide una respuesta enviada a toda la red local, porque aún no tiene dirección.",
            "Der Client bittet um eine Antwort an das ganze lokale Netz, weil er noch keine Adresse hat.",
            "Клиент просит отправить ответ всей локальной сети, потому что у него ещё нет адреса.",
        ],
    ),
    (
        "dhcp.flags.reserved",
        [
            "Reserved bits that should be 0.",
            "Bits réservés, qui devraient valoir 0.",
            "Bits reservados que deberían valer 0.",
            "Reservierte Bits, die 0 sein sollten.",
            "Зарезервированные биты, которые должны быть равны 0.",
        ],
    ),
    (
        "dhcp.ip.client",
        [
            "Address the client already uses, 0.0.0.0 if it has none.",
            "Adresse déjà utilisée par le client, 0.0.0.0 s'il n'en a pas.",
            "Dirección que el cliente ya usa, 0.0.0.0 si no tiene ninguna.",
            "Adresse, die der Client bereits verwendet, 0.0.0.0 wenn er keine hat.",
            "Адрес, который клиент уже использует; 0.0.0.0, если адреса нет.",
        ],
    ),
    (
        "dhcp.ip.your",
        [
            "Address the server gives or offers to the client.",
            "Adresse que le serveur attribue ou propose au client.",
            "Dirección que el servidor asigna u ofrece al cliente.",
            "Adresse, die der Server dem Client gibt oder anbietet.",
            "Адрес, который сервер выдаёт или предлагает клиенту.",
        ],
    ),
    (
        "dhcp.ip.server",
        [
            "Server to contact for the next step, mostly for starting over the network.",
            "Serveur à contacter pour l'étape suivante, surtout pour un démarrage par le réseau.",
            "Servidor al que contactar en el siguiente paso, sobre todo para arrancar por la red.",
            "Server für den nächsten Schritt, vor allem beim Starten über das Netzwerk.",
            "Сервер, к которому нужно обратиться на следующем шаге, в основном для загрузки по сети.",
        ],
    ),
    (
        "dhcp.ip.relay",
        [
            "Relay that passed the message on, when the server is on another network.",
            "Relais qui a transmis le message, quand le serveur est sur un autre réseau.",
            "Relé que transmitió el mensaje, cuando el servidor está en otra red.",
            "Relay, das die Nachricht weitergeleitet hat, wenn der Server in einem anderen Netz steht.",
            "Ретранслятор, который передал сообщение, когда сервер находится в другой сети.",
        ],
    ),
    (
        "dhcp.hw.mac_addr",
        [
            "MAC address of the client; it identifies the device asking for an address.",
            "Adresse MAC du client\u{a0}; elle identifie l'appareil qui demande une adresse.",
            "Dirección MAC del cliente; identifica el dispositivo que pide una dirección.",
            "MAC-Adresse des Clients; sie bezeichnet das Gerät, das eine Adresse anfordert.",
            "MAC-адрес клиента; он указывает на устройство, которое запрашивает адрес.",
        ],
    ),
    (
        "dhcp.hw.addr_padding",
        [
            "Unused bytes after the MAC address.",
            "Octets inutilisés après l'adresse MAC.",
            "Bytes sin usar después de la dirección MAC.",
            "Ungenutzte Bytes nach der MAC-Adresse.",
            "Неиспользуемые байты после MAC-адреса.",
        ],
    ),
    (
        "dhcp.server",
        [
            "Name of the server, rarely filled in.",
            "Nom du serveur, rarement renseigné.",
            "Nombre del servidor, que rara vez se indica.",
            "Name des Servers, selten ausgefüllt.",
            "Имя сервера, заполняется редко.",
        ],
    ),
    (
        "dhcp.file",
        [
            "File to load for starting over the network.",
            "Fichier à charger pour un démarrage par le réseau.",
            "Archivo que se debe cargar para arrancar por la red.",
            "Datei, die beim Starten über das Netzwerk geladen werden soll.",
            "Файл, который нужно загрузить при запуске по сети.",
        ],
    ),
    (
        "dhcp.cookie",
        [
            "Fixed value announcing that DHCP options follow.",
            "Valeur fixe qui annonce la présence d'options DHCP.",
            "Valor fijo que anuncia que siguen opciones DHCP.",
            "Fester Wert, der ankündigt, dass DHCP-Optionen folgen.",
            "Постоянное значение, которое сообщает, что дальше идут параметры DHCP.",
        ],
    ),
    (
        "dhcp.option",
        [
            "One setting given or asked for.",
            "Un réglage donné ou demandé.",
            "Un ajuste dado o solicitado.",
            "Eine mitgeteilte oder angeforderte Einstellung.",
            "Одна переданная или запрошенная настройка.",
        ],
    ),
    (
        "dhcp.option.type",
        [
            "Number that identifies the option.",
            "Numéro qui identifie l'option.",
            "Número que identifica la opción.",
            "Nummer, die die Option bezeichnet.",
            "Номер, обозначающий параметр.",
        ],
    ),
    (
        "dhcp.option.length",
        [
            "Length of the option in bytes.",
            "Longueur de l'option en octets.",
            "Longitud de la opción en bytes.",
            "Länge der Option in Bytes.",
            "Длина параметра в байтах.",
        ],
    ),
    (
        "dhcp.option.value",
        [
            "Content of the option, not decoded.",
            "Contenu de l'option, non décodé.",
            "Contenido de la opción, sin decodificar.",
            "Inhalt der Option, nicht dekodiert.",
            "Содержимое параметра, не декодировано.",
        ],
    ),
    (
        "dhcp.option.dhcp",
        [
            "Step of the exchange: discover, offer, request, then acknowledge.",
            "Étape de l'échange\u{a0}: découverte, offre, demande, puis confirmation.",
            "Etapa del intercambio: descubrimiento, oferta, solicitud y, por último, confirmación.",
            "Schritt des Austauschs: Suche, Angebot, Anforderung, dann Bestätigung.",
            "Шаг обмена: поиск, предложение, запрос, затем подтверждение.",
        ],
    ),
    (
        "dhcp.option.subnet_mask",
        [
            "Tells which addresses belong to the local network.",
            "Indique quelles adresses font partie du réseau local.",
            "Indica qué direcciones pertenecen a la red local.",
            "Gibt an, welche Adressen zum lokalen Netz gehören.",
            "Показывает, какие адреса принадлежат локальной сети.",
        ],
    ),
    (
        "dhcp.option.router",
        [
            "Default gateway: the router that leads out of the local network.",
            "Passerelle par défaut\u{a0}: le routeur qui permet de sortir du réseau local.",
            "Puerta de enlace predeterminada: el router que permite salir de la red local.",
            "Standardgateway: der Router, der aus dem lokalen Netz hinausführt.",
            "Шлюз по умолчанию: маршрутизатор, через который выходят из локальной сети.",
        ],
    ),
    (
        "dhcp.option.domain_name_server",
        [
            "DNS server the client should use; check it when names are not found.",
            "Serveur DNS que le client doit utiliser\u{a0}; à vérifier quand les noms ne sont pas trouvés.",
            "Servidor DNS que debe usar el cliente; conviene revisarlo cuando no se encuentran los nombres.",
            "DNS-Server, den der Client verwenden soll; bei nicht gefundenen Namen lohnt sich ein Blick darauf.",
            "DNS-сервер, который должен использовать клиент; его стоит проверить, если имена не находятся.",
        ],
    ),
    (
        "dhcp.option.ntp_server",
        [
            "Time server the client should use.",
            "Serveur de temps que le client doit utiliser.",
            "Servidor de hora que debe usar el cliente.",
            "Zeitserver, den der Client verwenden soll.",
            "Сервер времени, который должен использовать клиент.",
        ],
    ),
    (
        "dhcp.option.hostname",
        [
            "Name the device gives itself; useful to recognize it.",
            "Nom que l'appareil se donne\u{a0}; utile pour le reconnaître.",
            "Nombre que el dispositivo se da a sí mismo; útil para reconocerlo.",
            "Name, den sich das Gerät selbst gibt; hilfreich, um es zu erkennen.",
            "Имя, которым устройство называет себя; помогает его узнать.",
        ],
    ),
    (
        "dhcp.option.domain_name",
        [
            "Domain name to complete short names with.",
            "Nom de domaine qui sert à compléter les noms courts.",
            "Nombre de dominio con el que se completan los nombres cortos.",
            "Domainname, mit dem kurze Namen ergänzt werden.",
            "Доменное имя, которым дополняются короткие имена.",
        ],
    ),
    (
        "dhcp.option.broadcast_address",
        [
            "Address that reaches every machine on the local network.",
            "Adresse qui atteint toutes les machines du réseau local.",
            "Dirección que llega a todas las máquinas de la red local.",
            "Adresse, die alle Rechner im lokalen Netz erreicht.",
            "Адрес, по которому доступны сразу все машины локальной сети.",
        ],
    ),
    (
        "dhcp.option.interface_mtu",
        [
            "Largest packet size to use on this network.",
            "Plus grande taille de paquet à utiliser sur ce réseau.",
            "Mayor tamaño de paquete que se debe usar en esta red.",
            "Größte Paketgröße, die in diesem Netz verwendet werden soll.",
            "Наибольший размер пакета для этой сети.",
        ],
    ),
    (
        "dhcp.option.requested_ip_address",
        [
            "Address the client would like to get, often the one it had before.",
            "Adresse que le client souhaite obtenir, souvent celle qu'il avait déjà.",
            "Dirección que el cliente querría obtener, a menudo la que tenía antes.",
            "Adresse, die der Client gern hätte, oft seine vorherige.",
            "Адрес, который клиент хотел бы получить; часто тот, что был у него раньше.",
        ],
    ),
    (
        "dhcp.option.ip_address_lease_time",
        [
            "Number of seconds the address is lent for.",
            "Nombre de secondes pendant lesquelles l'adresse est prêtée.",
            "Número de segundos durante los que se presta la dirección.",
            "Anzahl der Sekunden, für die die Adresse verliehen wird.",
            "Число секунд, на которое выдаётся адрес.",
        ],
    ),
    (
        "dhcp.option.renewal_time_value",
        [
            "Number of seconds before the client asks to extend the loan.",
            "Nombre de secondes avant que le client demande à prolonger le prêt.",
            "Número de segundos antes de que el cliente pida prolongar el préstamo.",
            "Anzahl der Sekunden, bis der Client um eine Verlängerung der Leihe bittet.",
            "Число секунд, через которое клиент просит продлить аренду адреса.",
        ],
    ),
    (
        "dhcp.option.rebinding_time_value",
        [
            "Number of seconds before the client turns to any server to extend the loan.",
            "Nombre de secondes avant que le client s'adresse à n'importe quel serveur pour prolonger le prêt.",
            "Número de segundos antes de que el cliente recurra a cualquier servidor para prolongar el préstamo.",
            "Anzahl der Sekunden, bis sich der Client für die Verlängerung an einen beliebigen Server wendet.",
            "Число секунд, через которое клиент обращается за продлением аренды к любому серверу.",
        ],
    ),
    (
        "dhcp.option.dhcp_server_id",
        [
            "Server concerned by the message; two different ones may reveal an unwanted DHCP server.",
            "Serveur concerné par le message\u{a0}; en voir deux différents peut révéler un serveur DHCP non prévu.",
            "Servidor al que se refiere el mensaje; ver dos distintos puede revelar un servidor DHCP no deseado.",
            "Server, um den es in der Nachricht geht; zwei verschiedene können auf einen unerwünschten DHCP-Server hinweisen.",
            "Сервер, к которому относится сообщение; два разных могут указывать на лишний DHCP-сервер в сети.",
        ],
    ),
    (
        "dhcp.option.dhcp_max_message_size",
        [
            "Largest DHCP message the client accepts.",
            "Plus grand message DHCP accepté par le client.",
            "Mayor mensaje DHCP que acepta el cliente.",
            "Größte DHCP-Nachricht, die der Client akzeptiert.",
            "Наибольшее сообщение DHCP, которое принимает клиент.",
        ],
    ),
    (
        "dhcp.option.request_list",
        [
            "Settings the client would like to receive.",
            "Réglages que le client souhaite recevoir.",
            "Ajustes que el cliente querría recibir.",
            "Einstellungen, die der Client gern erhalten möchte.",
            "Настройки, которые клиент хотел бы получить.",
        ],
    ),
    (
        "dhcp.option.request_list_item",
        [
            "One setting the client would like to receive.",
            "Un réglage que le client souhaite recevoir.",
            "Un ajuste que el cliente querría recibir.",
            "Eine Einstellung, die der Client gern erhalten möchte.",
            "Одна из настроек, которые клиент хотел бы получить.",
        ],
    ),
    (
        "dhcp.option.vendor_class_id",
        [
            "Text by which the device describes its type or system.",
            "Texte par lequel l'appareil décrit son type ou son système.",
            "Texto con el que el dispositivo describe su tipo o su sistema.",
            "Text, mit dem das Gerät seine Art oder sein System beschreibt.",
            "Текст, которым устройство описывает свой тип или систему.",
        ],
    ),
    (
        "dhcp.option.client_id",
        [
            "Identifier the client chose, often built from its MAC address.",
            "Identifiant choisi par le client, souvent construit à partir de son adresse MAC.",
            "Identificador elegido por el cliente, a menudo creado a partir de su dirección MAC.",
            "Vom Client gewählte Kennung, oft aus seiner MAC-Adresse gebildet.",
            "Идентификатор, выбранный клиентом; часто он составлен из его MAC-адреса.",
        ],
    ),
    (
        "dhcp.option.message",
        [
            "Explanation given by the server, usually after a refusal.",
            "Explication donnée par le serveur, en général après un refus.",
            "Explicación dada por el servidor, normalmente tras un rechazo.",
            "Erklärung des Servers, meist nach einer Ablehnung.",
            "Пояснение сервера, обычно после отказа.",
        ],
    ),
    (
        "dhcp.option.end",
        [
            "Marks the end of the options.",
            "Marque la fin des options.",
            "Marca el final de las opciones.",
            "Markiert das Ende der Optionen.",
            "Обозначает конец списка параметров.",
        ],
    ),
    (
        "dhcp.option.padding",
        [
            "Filler without meaning.",
            "Remplissage sans signification.",
            "Relleno sin significado.",
            "Füllbytes ohne Bedeutung.",
            "Заполнение, не несущее смысла.",
        ],
    ),
    (
        "dhcp.hw.addr",
        [
            "Hardware address of the client, when it is not a MAC address.",
            "Adresse matérielle du client, quand ce n'est pas une adresse MAC.",
            "Dirección de hardware del cliente, cuando no es una dirección MAC.",
            "Hardwareadresse des Clients, wenn es keine MAC-Adresse ist.",
            "Аппаратный адрес клиента, если это не MAC-адрес.",
        ],
    ),
    // HTTP
    (
        "http.request",
        [
            "True when the message is a request from a client.",
            "Vrai quand le message est une requête d'un client.",
            "Verdadero cuando el mensaje es una petición de un cliente.",
            "Wahr, wenn die Nachricht eine Anfrage eines Clients ist.",
            "Истинно, если сообщение является запросом клиента.",
        ],
    ),
    (
        "http.response",
        [
            "True when the message is a response from a server.",
            "Vrai quand le message est une réponse d'un serveur.",
            "Verdadero cuando el mensaje es una respuesta de un servidor.",
            "Wahr, wenn die Nachricht eine Antwort eines Servers ist.",
            "Истинно, если сообщение является ответом сервера.",
        ],
    ),
    (
        "http.request.line",
        [
            "One line of the request.",
            "Une ligne de la requête.",
            "Una línea de la petición.",
            "Eine Zeile der Anfrage.",
            "Одна строка запроса.",
        ],
    ),
    (
        "http.request.method",
        [
            "Action asked for: GET to read, POST to send data.",
            "Action demandée\u{a0}: GET pour lire, POST pour envoyer des données.",
            "Acción solicitada: GET para leer, POST para enviar datos.",
            "Gewünschte Aktion: GET zum Lesen, POST zum Senden von Daten.",
            "Запрошенное действие: GET — прочитать, POST — отправить данные.",
        ],
    ),
    (
        "http.request.uri",
        [
            "Path of the page or resource asked for.",
            "Chemin de la page ou de la ressource demandée.",
            "Ruta de la página o del recurso solicitado.",
            "Pfad der angeforderten Seite oder Ressource.",
            "Путь к запрошенной странице или ресурсу.",
        ],
    ),
    (
        "http.request.full_uri",
        [
            "Complete address asked for, with the name of the site.",
            "Adresse complète demandée, avec le nom du site.",
            "Dirección completa solicitada, con el nombre del sitio.",
            "Vollständige angeforderte Adresse, mit dem Namen der Website.",
            "Полный запрошенный адрес вместе с именем сайта.",
        ],
    ),
    (
        "http.request.version",
        [
            "HTTP version used by the client.",
            "Version de HTTP utilisée par le client.",
            "Versión de HTTP que usa el cliente.",
            "Vom Client verwendete HTTP-Version.",
            "Версия HTTP, которую использует клиент.",
        ],
    ),
    (
        "http.response.line",
        [
            "One line of the response.",
            "Une ligne de la réponse.",
            "Una línea de la respuesta.",
            "Eine Zeile der Antwort.",
            "Одна строка ответа.",
        ],
    ),
    (
        "http.response.version",
        [
            "HTTP version used by the server.",
            "Version de HTTP utilisée par le serveur.",
            "Versión de HTTP que usa el servidor.",
            "Vom Server verwendete HTTP-Version.",
            "Версия HTTP, которую использует сервер.",
        ],
    ),
    (
        "http.response.code",
        [
            "Result: 2xx for success, 3xx for a redirect, 4xx for a problem with the request, 5xx for a server failure.",
            "Résultat\u{a0}: 2xx en cas de succès, 3xx pour une redirection, 4xx pour un problème dans la requête, 5xx pour une panne du serveur.",
            "Resultado: 2xx si hubo éxito, 3xx para una redirección, 4xx para un problema con la petición, 5xx para un fallo del servidor.",
            "Ergebnis: 2xx bei Erfolg, 3xx für eine Weiterleitung, 4xx für ein Problem mit der Anfrage, 5xx für einen Fehler des Servers.",
            "Результат: 2xx — успех, 3xx — перенаправление, 4xx — проблема с запросом, 5xx — сбой на сервере.",
        ],
    ),
    (
        "http.response.phrase",
        [
            "Short text that goes with the result code.",
            "Court texte qui accompagne le code de résultat.",
            "Texto breve que acompaña al código de resultado.",
            "Kurzer Text, der zum Ergebniscode gehört.",
            "Короткий текст, сопровождающий код результата.",
        ],
    ),
    (
        "http.header",
        [
            "One header line, a name followed by its value.",
            "Une ligne d'en-tête, un nom suivi de sa valeur.",
            "Una línea de cabecera: un nombre seguido de su valor.",
            "Eine Headerzeile, ein Name gefolgt von seinem Wert.",
            "Одна строка заголовка: имя, за которым следует значение.",
        ],
    ),
    (
        "http.header.name",
        [
            "Name of the header.",
            "Nom de l'en-tête.",
            "Nombre de la cabecera.",
            "Name des Headers.",
            "Имя заголовка.",
        ],
    ),
    (
        "http.header.value",
        [
            "Value of the header.",
            "Valeur de l'en-tête.",
            "Valor de la cabecera.",
            "Wert des Headers.",
            "Значение заголовка.",
        ],
    ),
    (
        "http.host",
        [
            "Name of the site asked for; one server may host several.",
            "Nom du site demandé\u{a0}; un même serveur peut en héberger plusieurs.",
            "Nombre del sitio solicitado; un mismo servidor puede alojar varios.",
            "Name der angeforderten Website; ein Server kann mehrere beherbergen.",
            "Имя запрошенного сайта; на одном сервере их может быть несколько.",
        ],
    ),
    (
        "http.user_agent",
        [
            "Program that makes the request, as it describes itself.",
            "Programme qui fait la requête, tel qu'il se décrit.",
            "Programa que hace la petición, tal como se describe a sí mismo.",
            "Programm, das die Anfrage stellt, nach eigener Angabe.",
            "Программа, отправившая запрос, как она сама себя описывает.",
        ],
    ),
    (
        "http.server",
        [
            "Software of the server, as it describes itself.",
            "Logiciel du serveur, tel qu'il se décrit.",
            "Software del servidor, tal como se describe a sí mismo.",
            "Software des Servers, nach eigener Angabe.",
            "Программа сервера, как она сама себя описывает.",
        ],
    ),
    (
        "http.content_type",
        [
            "Kind of content sent, for example a web page or an image.",
            "Type du contenu envoyé, par exemple une page web ou une image.",
            "Tipo de contenido enviado, por ejemplo una página web o una imagen.",
            "Art des gesendeten Inhalts, zum Beispiel eine Webseite oder ein Bild.",
            "Вид отправленного содержимого, например веб-страница или изображение.",
        ],
    ),
    (
        "http.content_length",
        [
            "Size of the content in bytes.",
            "Taille du contenu en octets.",
            "Tamaño del contenido en bytes.",
            "Größe des Inhalts in Bytes.",
            "Размер содержимого в байтах.",
        ],
    ),
    (
        "http.content_length_header",
        [
            "Size of the content, as written in the header.",
            "Taille du contenu, telle qu'écrite dans l'en-tête.",
            "Tamaño del contenido, tal como figura en la cabecera.",
            "Größe des Inhalts, wie sie im Header steht.",
            "Размер содержимого, указанный в заголовке.",
        ],
    ),
    (
        "http.content_encoding",
        [
            "Compression applied to the content.",
            "Compression appliquée au contenu.",
            "Compresión aplicada al contenido.",
            "Auf den Inhalt angewendete Komprimierung.",
            "Сжатие, применённое к содержимому.",
        ],
    ),
    (
        "http.transfer_encoding",
        [
            "Way the content is cut for transport, for example in chunks of announced size.",
            "Façon dont le contenu est découpé pour le transport, par exemple en morceaux de taille annoncée.",
            "Forma en que se divide el contenido para el transporte, por ejemplo en trozos de tamaño anunciado.",
            "Art, wie der Inhalt für den Transport zerlegt wird, zum Beispiel in Stücke mit angegebener Größe.",
            "Способ разбить содержимое для передачи, например на части с указанным размером.",
        ],
    ),
    (
        "http.connection",
        [
            "Says whether the connection stays open after the exchange.",
            "Indique si la connexion reste ouverte après l'échange.",
            "Indica si la conexión sigue abierta después del intercambio.",
            "Gibt an, ob die Verbindung nach dem Austausch offen bleibt.",
            "Показывает, остаётся ли соединение открытым после обмена.",
        ],
    ),
    (
        "http.upgrade",
        [
            "Protocol the client offers to switch to, for example WebSocket.",
            "Protocole vers lequel le client propose de passer, par exemple WebSocket.",
            "Protocolo al que el cliente propone cambiar, por ejemplo WebSocket.",
            "Protokoll, zu dem der Client wechseln möchte, zum Beispiel WebSocket.",
            "Протокол, на который клиент предлагает перейти, например WebSocket.",
        ],
    ),
    (
        "http.accept",
        [
            "Kinds of content the client accepts.",
            "Types de contenu acceptés par le client.",
            "Tipos de contenido que acepta el cliente.",
            "Arten von Inhalten, die der Client akzeptiert.",
            "Виды содержимого, которые принимает клиент.",
        ],
    ),
    (
        "http.accept_language",
        [
            "Languages the client prefers.",
            "Langues préférées du client.",
            "Idiomas que prefiere el cliente.",
            "Vom Client bevorzugte Sprachen.",
            "Языки, которые предпочитает клиент.",
        ],
    ),
    (
        "http.accept_encoding",
        [
            "Compressions the client understands.",
            "Compressions comprises par le client.",
            "Compresiones que entiende el cliente.",
            "Komprimierungen, die der Client versteht.",
            "Способы сжатия, которые понимает клиент.",
        ],
    ),
    (
        "http.referer",
        [
            "Page the request comes from.",
            "Page d'où provient la requête.",
            "Página de la que procede la petición.",
            "Seite, von der die Anfrage kommt.",
            "Страница, с которой пришёл запрос.",
        ],
    ),
    (
        "http.location",
        [
            "Address the client is sent to by a redirect.",
            "Adresse vers laquelle le client est redirigé.",
            "Dirección a la que una redirección envía al cliente.",
            "Adresse, zu der eine Weiterleitung den Client schickt.",
            "Адрес, на который клиента отправляет перенаправление.",
        ],
    ),
    (
        "http.cookie",
        [
            "Data the site stored in the browser; it may give access to a session, so do not share it.",
            "Données que le site a déposées dans le navigateur\u{a0}; elles peuvent donner accès à une session, donc ne les partagez pas.",
            "Datos que el sitio guardó en el navegador; pueden dar acceso a una sesión, así que no los compartas.",
            "Daten, die die Website im Browser gespeichert hat; sie können Zugang zu einer Sitzung geben, also gib sie nicht weiter.",
            "Данные, которые сайт сохранил в браузере; они могут дать доступ к сеансу, поэтому не передавай их никому.",
        ],
    ),
    (
        "http.set_cookie",
        [
            "Data the site asks the browser to keep; it may give access to a session, so do not share it.",
            "Données que le site demande au navigateur de conserver\u{a0}; elles peuvent donner accès à une session, donc ne les partagez pas.",
            "Datos que el sitio pide al navegador que guarde; pueden dar acceso a una sesión, así que no los compartas.",
            "Daten, die der Browser für die Website speichern soll; sie können Zugang zu einer Sitzung geben, also gib sie nicht weiter.",
            "Данные, которые сайт просит браузер сохранить; они могут дать доступ к сеансу, поэтому не передавай их никому.",
        ],
    ),
    (
        "http.authorization",
        [
            "Credentials sent to the site; readable here because HTTP is not encrypted, so do not share them.",
            "Identifiants envoyés au site\u{a0}; ils sont lisibles ici car HTTP n'est pas chiffré, donc ne les partagez pas.",
            "Credenciales enviadas al sitio; aquí se pueden leer porque HTTP no está cifrado, así que no las compartas.",
            "An die Website gesendete Zugangsdaten; hier lesbar, weil HTTP nicht verschlüsselt ist, also gib sie nicht weiter.",
            "Учётные данные, отправленные сайту; здесь их можно прочитать, потому что HTTP не шифруется, поэтому не передавай их никому.",
        ],
    ),
    (
        "http.cache_control",
        [
            "Says whether and for how long the content may be kept.",
            "Indique si le contenu peut être conservé, et combien de temps.",
            "Indica si se puede conservar el contenido y durante cuánto tiempo.",
            "Gibt an, ob und wie lange der Inhalt aufbewahrt werden darf.",
            "Показывает, можно ли хранить содержимое и как долго.",
        ],
    ),
    (
        "http.date",
        [
            "Date at which the server prepared the response.",
            "Date à laquelle le serveur a préparé la réponse.",
            "Fecha en la que el servidor preparó la respuesta.",
            "Datum, an dem der Server die Antwort erstellt hat.",
            "Дата, когда сервер подготовил ответ.",
        ],
    ),
    (
        "http.last_modified",
        [
            "Date of the last change of the content.",
            "Date de la dernière modification du contenu.",
            "Fecha del último cambio del contenido.",
            "Datum der letzten Änderung des Inhalts.",
            "Дата последнего изменения содержимого.",
        ],
    ),
    (
        "http.file_data",
        [
            "Content of the message, after the headers.",
            "Contenu du message, après les en-têtes.",
            "Contenido del mensaje, después de las cabeceras.",
            "Inhalt der Nachricht, nach den Headern.",
            "Содержимое сообщения после заголовков.",
        ],
    ),
    // TLS
    (
        "tls.record",
        [
            "Envelope in which TLS sends its messages and the encrypted data.",
            "Enveloppe dans laquelle TLS envoie ses messages et les données chiffrées.",
            "Envoltorio en el que TLS envía sus mensajes y los datos cifrados.",
            "Umschlag, in dem TLS seine Nachrichten und die verschlüsselten Daten sendet.",
            "Конверт, в котором TLS отправляет свои сообщения и зашифрованные данные.",
        ],
    ),
    (
        "tls.record.content_type",
        [
            "Kind of content: 22 for the opening exchange, 23 for encrypted data, 21 for an alert.",
            "Type du contenu\u{a0}: 22 pour l'échange d'ouverture, 23 pour des données chiffrées, 21 pour une alerte.",
            "Tipo de contenido: 22 para el intercambio inicial, 23 para datos cifrados, 21 para una alerta.",
            "Art des Inhalts: 22 für den Handshake zu Beginn, 23 für verschlüsselte Daten, 21 für eine Warnmeldung.",
            "Вид содержимого: 22 — начальный обмен, 23 — зашифрованные данные, 21 — оповещение.",
        ],
    ),
    (
        "tls.record.opaque_type",
        [
            "Outer content type; the real one is encrypted.",
            "Type de contenu extérieur\u{a0}; le vrai est chiffré.",
            "Tipo de contenido exterior; el verdadero está cifrado.",
            "Äußerer Inhaltstyp; der echte ist verschlüsselt.",
            "Внешний тип содержимого; настоящий зашифрован.",
        ],
    ),
    (
        "tls.record.version",
        [
            "Version written for compatibility; it does not give the version really used.",
            "Version écrite par souci de compatibilité\u{a0}; elle ne donne pas la version réellement utilisée.",
            "Versión escrita por compatibilidad; no indica la versión que se usa realmente.",
            "Aus Kompatibilitätsgründen angegebene Version; sie nennt nicht die tatsächlich verwendete.",
            "Версия, указанная ради совместимости; она не говорит, какая версия используется на самом деле.",
        ],
    ),
    (
        "tls.record.length",
        [
            "Size of the record in bytes.",
            "Taille de l'enregistrement en octets.",
            "Tamaño del registro en bytes.",
            "Größe des Records in Bytes.",
            "Размер записи в байтах.",
        ],
    ),
    (
        "tls.app_data",
        [
            "Encrypted data; it cannot be read without the keys of the session.",
            "Données chiffrées\u{a0}; elles sont illisibles sans les clés de la session.",
            "Datos cifrados; no se pueden leer sin las claves de la sesión.",
            "Verschlüsselte Daten; ohne die Schlüssel der Sitzung sind sie nicht lesbar.",
            "Зашифрованные данные; без ключей сеанса их не прочитать.",
        ],
    ),
    (
        "tls.change_cipher_spec",
        [
            "Announces the switch to encryption; kept in TLS 1.3 for compatibility only.",
            "Annonce le passage au chiffrement\u{a0}; conservé dans TLS 1.3 uniquement par compatibilité.",
            "Anuncia el paso al cifrado; en TLS 1.3 se conserva solo por compatibilidad.",
            "Kündigt den Wechsel zur Verschlüsselung an; in TLS 1.3 nur noch aus Kompatibilitätsgründen vorhanden.",
            "Объявляет о переходе к шифрованию; в TLS 1.3 сохранено только ради совместимости.",
        ],
    ),
    (
        "tls.alert_message",
        [
            "Message that reports a problem or the end of the session.",
            "Message qui signale un problème ou la fin de la session.",
            "Mensaje que avisa de un problema o del final de la sesión.",
            "Nachricht, die ein Problem oder das Ende der Sitzung meldet.",
            "Сообщение о проблеме или о завершении сеанса.",
        ],
    ),
    (
        "tls.alert_message.level",
        [
            "Severity: 1 for a warning, 2 for a failure that ends the session.",
            "Gravité\u{a0}: 1 pour un avertissement, 2 pour un échec qui met fin à la session.",
            "Gravedad: 1 para una advertencia, 2 para un fallo que termina la sesión.",
            "Schweregrad: 1 für eine Warnung, 2 für einen Fehler, der die Sitzung beendet.",
            "Серьёзность: 1 — предупреждение, 2 — ошибка, завершающая сеанс.",
        ],
    ),
    (
        "tls.alert_message.desc",
        [
            "Reason for the alert; 0 is a normal close, others often point to a certificate or version problem.",
            "Raison de l'alerte\u{a0}; 0 est une fermeture normale, les autres désignent souvent un problème de certificat ou de version.",
            "Motivo de la alerta; 0 es un cierre normal, los demás suelen señalar un problema de certificado o de versión.",
            "Grund der Meldung; 0 ist ein normales Ende, andere Werte deuten oft auf ein Problem mit Zertifikat oder Version hin.",
            "Причина оповещения; 0 — обычное завершение, другие значения часто указывают на проблему с сертификатом или версией.",
        ],
    ),
    (
        "tls.handshake",
        [
            "Message of the exchange that sets up encryption.",
            "Message de l'échange qui met en place le chiffrement.",
            "Mensaje del intercambio que establece el cifrado.",
            "Nachricht des Austauschs, der die Verschlüsselung einrichtet.",
            "Сообщение обмена, в котором настраивается шифрование.",
        ],
    ),
    (
        "tls.handshake.type",
        [
            "Step of the opening exchange: 1 for the client's greeting, 2 for the server's, 11 for the certificate.",
            "Étape de l'échange d'ouverture\u{a0}: 1 pour le message d'accueil du client, 2 pour celui du serveur, 11 pour le certificat.",
            "Etapa del intercambio inicial: 1 para el saludo del cliente, 2 para el del servidor, 11 para el certificado.",
            "Schritt des Handshakes: 1 für die Begrüßung des Clients, 2 für die des Servers, 11 für das Zertifikat.",
            "Шаг начального обмена: 1 — приветствие клиента, 2 — приветствие сервера, 11 — сертификат.",
        ],
    ),
    (
        "tls.handshake.length",
        [
            "Size of the handshake message in bytes.",
            "Taille du message d'ouverture en octets.",
            "Tamaño del mensaje de negociación en bytes.",
            "Größe der Handshake-Nachricht in Bytes.",
            "Размер сообщения рукопожатия в байтах.",
        ],
    ),
    (
        "tls.handshake.version",
        [
            "Version announced for compatibility; TLS 1.3 gives the real one in the supported versions extension.",
            "Version annoncée par compatibilité\u{a0}; TLS 1.3 donne la vraie dans l'extension des versions prises en charge.",
            "Versión anunciada por compatibilidad; TLS 1.3 da la verdadera en la extensión de versiones admitidas.",
            "Aus Kompatibilitätsgründen angegebene Version; TLS 1.3 nennt die echte in der Erweiterung der unterstützten Versionen.",
            "Версия, объявленная ради совместимости; TLS 1.3 указывает настоящую в расширении поддерживаемых версий.",
        ],
    ),
    (
        "tls.handshake.random",
        [
            "Random bytes that make each session unique.",
            "Octets aléatoires qui rendent chaque session unique.",
            "Bytes aleatorios que hacen única cada sesión.",
            "Zufällige Bytes, die jede Sitzung einzigartig machen.",
            "Случайные байты, которые делают каждый сеанс уникальным.",
        ],
    ),
    (
        "tls.handshake.session_id_length",
        [
            "Length of the session identifier in bytes.",
            "Longueur de l'identifiant de session en octets.",
            "Longitud del identificador de sesión en bytes.",
            "Länge der Sitzungskennung in Bytes.",
            "Длина идентификатора сеанса в байтах.",
        ],
    ),
    (
        "tls.handshake.session_id",
        [
            "Identifier used to resume an earlier session.",
            "Identifiant qui sert à reprendre une session antérieure.",
            "Identificador que sirve para reanudar una sesión anterior.",
            "Kennung, mit der eine frühere Sitzung fortgesetzt wird.",
            "Идентификатор, который служит для возобновления прежнего сеанса.",
        ],
    ),
    (
        "tls.handshake.cipher_suites_length",
        [
            "Size of the list of encryption methods in bytes.",
            "Taille de la liste des méthodes de chiffrement en octets.",
            "Tamaño de la lista de métodos de cifrado en bytes.",
            "Größe der Liste der Verschlüsselungsverfahren in Bytes.",
            "Размер списка методов шифрования в байтах.",
        ],
    ),
    (
        "tls.handshake.ciphersuites",
        [
            "Encryption methods the client accepts.",
            "Méthodes de chiffrement acceptées par le client.",
            "Métodos de cifrado que acepta el cliente.",
            "Verschlüsselungsverfahren, die der Client akzeptiert.",
            "Методы шифрования, которые принимает клиент.",
        ],
    ),
    (
        "tls.handshake.ciphersuite",
        [
            "Encryption method offered by the client, or chosen by the server.",
            "Méthode de chiffrement proposée par le client, ou choisie par le serveur.",
            "Método de cifrado propuesto por el cliente o elegido por el servidor.",
            "Verschlüsselungsverfahren, vom Client angeboten oder vom Server gewählt.",
            "Метод шифрования, предложенный клиентом или выбранный сервером.",
        ],
    ),
    (
        "tls.handshake.comp_methods_length",
        [
            "Size of the list of compression methods.",
            "Taille de la liste des méthodes de compression.",
            "Tamaño de la lista de métodos de compresión.",
            "Größe der Liste der Komprimierungsverfahren.",
            "Размер списка методов сжатия.",
        ],
    ),
    (
        "tls.handshake.comp_methods",
        [
            "Compression methods offered; compression is no longer used in TLS.",
            "Méthodes de compression proposées\u{a0}; la compression n'est plus utilisée dans TLS.",
            "Métodos de compresión propuestos; la compresión ya no se usa en TLS.",
            "Angebotene Komprimierungsverfahren; Komprimierung wird in TLS nicht mehr verwendet.",
            "Предложенные методы сжатия; в TLS сжатие больше не используется.",
        ],
    ),
    (
        "tls.handshake.comp_method",
        [
            "Compression method; 0 means none, the normal value.",
            "Méthode de compression\u{a0}; 0 signifie aucune, la valeur normale.",
            "Método de compresión; 0 significa ninguno, el valor normal.",
            "Komprimierungsverfahren; 0 bedeutet keines, der normale Wert.",
            "Метод сжатия; 0 означает, что сжатия нет, и это обычное значение.",
        ],
    ),
    (
        "tls.handshake.extensions_length",
        [
            "Size of all the extensions in bytes.",
            "Taille de l'ensemble des extensions en octets.",
            "Tamaño de todas las extensiones en bytes.",
            "Größe aller Erweiterungen in Bytes.",
            "Размер всех расширений в байтах.",
        ],
    ),
    (
        "tls.handshake.extension",
        [
            "Additional information attached to the greeting.",
            "Information complémentaire jointe au message d'accueil.",
            "Información adicional que acompaña al saludo.",
            "Zusätzliche Information zur Begrüßung.",
            "Дополнительные сведения, приложенные к приветствию.",
        ],
    ),
    (
        "tls.handshake.extension.type",
        [
            "Number that identifies the extension.",
            "Numéro qui identifie l'extension.",
            "Número que identifica la extensión.",
            "Nummer, die die Erweiterung bezeichnet.",
            "Номер, обозначающий расширение.",
        ],
    ),
    (
        "tls.handshake.extension.len",
        [
            "Length of the extension in bytes.",
            "Longueur de l'extension en octets.",
            "Longitud de la extensión en bytes.",
            "Länge der Erweiterung in Bytes.",
            "Длина расширения в байтах.",
        ],
    ),
    (
        "tls.handshake.extension.data",
        [
            "Content of the extension, not decoded.",
            "Contenu de l'extension, non décodé.",
            "Contenido de la extensión, sin decodificar.",
            "Inhalt der Erweiterung, nicht dekodiert.",
            "Содержимое расширения, не декодировано.",
        ],
    ),
    (
        "tls.handshake.extensions_server_name",
        [
            "Name the client announces in clear (SNI), usually the site it wants; with the ECH extension the real site may be hidden behind another name.",
            "Nom que le client annonce en clair (SNI), en général le site voulu\u{a0}; avec l'extension ECH, le vrai site peut être masqué derrière un autre nom.",
            "Nombre que el cliente anuncia sin cifrar (SNI), normalmente el sitio que busca; con la extensión ECH, el sitio real puede quedar oculto detrás de otro nombre.",
            "Name, den der Client unverschlüsselt nennt (SNI), meist die gewünschte Website; mit der Erweiterung ECH kann sich die echte Website hinter einem anderen Namen verbergen.",
            "Имя, которое клиент сообщает открыто (SNI), обычно это нужный ему сайт; с расширением ECH настоящий сайт может скрываться за другим именем.",
        ],
    ),
    (
        "tls.handshake.extensions_server_name_len",
        [
            "Length of the site name in bytes.",
            "Longueur du nom du site en octets.",
            "Longitud del nombre del sitio en bytes.",
            "Länge des Namens der Website in Bytes.",
            "Длина имени сайта в байтах.",
        ],
    ),
    (
        "tls.handshake.extensions_server_name_list_len",
        [
            "Size of the list of site names in bytes.",
            "Taille de la liste des noms de site en octets.",
            "Tamaño de la lista de nombres de sitio en bytes.",
            "Größe der Liste der Website-Namen in Bytes.",
            "Размер списка имён сайтов в байтах.",
        ],
    ),
    (
        "tls.handshake.extensions_server_name_type",
        [
            "Kind of name; 0 is a machine name.",
            "Type de nom\u{a0}; 0 correspond à un nom de machine.",
            "Tipo de nombre; 0 es un nombre de máquina.",
            "Art des Namens; 0 ist ein Rechnername.",
            "Вид имени; 0 означает имя машины.",
        ],
    ),
    (
        "tls.handshake.extensions_alpn_str",
        [
            "Application protocol offered or chosen, for example h2 for HTTP/2.",
            "Protocole applicatif proposé ou choisi, par exemple h2 pour HTTP/2.",
            "Protocolo de aplicación propuesto o elegido, por ejemplo h2 para HTTP/2.",
            "Angebotenes oder gewähltes Anwendungsprotokoll, zum Beispiel h2 für HTTP/2.",
            "Предложенный или выбранный прикладной протокол, например h2 для HTTP/2.",
        ],
    ),
    (
        "tls.handshake.extensions_alpn_str_len",
        [
            "Length of the application protocol name.",
            "Longueur du nom du protocole applicatif.",
            "Longitud del nombre del protocolo de aplicación.",
            "Länge des Namens des Anwendungsprotokolls.",
            "Длина имени прикладного протокола.",
        ],
    ),
    (
        "tls.handshake.extensions_alpn_len",
        [
            "Size of the list of application protocols.",
            "Taille de la liste des protocoles applicatifs.",
            "Tamaño de la lista de protocolos de aplicación.",
            "Größe der Liste der Anwendungsprotokolle.",
            "Размер списка прикладных протоколов.",
        ],
    ),
    (
        "tls.handshake.extensions.supported_version",
        [
            "TLS version offered by the client, or chosen by the server.",
            "Version de TLS proposée par le client, ou choisie par le serveur.",
            "Versión de TLS propuesta por el cliente o elegida por el servidor.",
            "TLS-Version, vom Client angeboten oder vom Server gewählt.",
            "Версия TLS, предложенная клиентом или выбранная сервером.",
        ],
    ),
    (
        "tls.handshake.extensions.supported_versions_len",
        [
            "Size of the list of TLS versions.",
            "Taille de la liste des versions de TLS.",
            "Tamaño de la lista de versiones de TLS.",
            "Größe der Liste der TLS-Versionen.",
            "Размер списка версий TLS.",
        ],
    ),
    (
        "tls.handshake.extensions_supported_group",
        [
            "Key exchange method the client understands.",
            "Méthode d'échange de clés comprise par le client.",
            "Método de intercambio de claves que entiende el cliente.",
            "Schlüsselaustauschverfahren, das der Client versteht.",
            "Метод обмена ключами, который понимает клиент.",
        ],
    ),
    (
        "tls.handshake.extensions_key_share_group",
        [
            "Key exchange method used for the key that follows.",
            "Méthode d'échange utilisée pour la clé qui suit.",
            "Método de intercambio usado para la clave que sigue.",
            "Austauschverfahren für den folgenden Schlüssel.",
            "Метод обмена, используемый для следующего далее ключа.",
        ],
    ),
    (
        "tls.handshake.sig_hash_alg",
        [
            "Signature method accepted to check the server's identity.",
            "Méthode de signature acceptée pour vérifier l'identité du serveur.",
            "Método de firma aceptado para comprobar la identidad del servidor.",
            "Signaturverfahren, das zur Prüfung der Identität des Servers akzeptiert wird.",
            "Метод подписи, допустимый для проверки подлинности сервера.",
        ],
    ),
    (
        "tls.handshake.certificates_length",
        [
            "Size of all the certificates in bytes.",
            "Taille de l'ensemble des certificats en octets.",
            "Tamaño de todos los certificados en bytes.",
            "Größe aller Zertifikate in Bytes.",
            "Размер всех сертификатов в байтах.",
        ],
    ),
    (
        "tls.handshake.certificate_length",
        [
            "Size of the certificate in bytes.",
            "Taille du certificat en octets.",
            "Tamaño del certificado en bytes.",
            "Größe des Zertifikats in Bytes.",
            "Размер сертификата в байтах.",
        ],
    ),
    (
        "tls.handshake.certificate",
        [
            "Certificate by which the server proves its identity.",
            "Certificat par lequel le serveur prouve son identité.",
            "Certificado con el que el servidor demuestra su identidad.",
            "Zertifikat, mit dem der Server seine Identität nachweist.",
            "Сертификат, которым сервер подтверждает свою подлинность.",
        ],
    ),
    (
        "tls.handshake.ja3",
        [
            "Fingerprint of the greeting, which hints at the program used.",
            "Empreinte du message d'accueil, qui donne un indice sur le programme utilisé.",
            "Huella del saludo, que da una pista sobre el programa usado.",
            "Fingerabdruck der Begrüßung, der einen Hinweis auf das verwendete Programm gibt.",
            "Отпечаток приветствия, который даёт подсказку об используемой программе.",
        ],
    ),
    (
        "tls.handshake.ja4",
        [
            "Fingerprint of the greeting, which hints at the program used.",
            "Empreinte du message d'accueil, qui donne un indice sur le programme utilisé.",
            "Huella del saludo, que da una pista sobre el programa usado.",
            "Fingerabdruck der Begrüßung, der einen Hinweis auf das verwendete Programm gibt.",
            "Отпечаток приветствия, который даёт подсказку об используемой программе.",
        ],
    ),
    (
        "tls.alert_message.encrypted",
        [
            "Encrypted alert; often the normal end of the session.",
            "Alerte chiffrée\u{a0}; souvent la fin normale de la session.",
            "Alerta cifrada; a menudo es el final normal de la sesión.",
            "Verschlüsselte Meldung; oft das normale Ende der Sitzung.",
            "Зашифрованное оповещение; часто это обычное завершение сеанса.",
        ],
    ),
    (
        "tls.heartbeat_message",
        [
            "Message that checks that the other side is still there.",
            "Message qui vérifie que l'autre côté est toujours là.",
            "Mensaje que comprueba que el otro lado sigue ahí.",
            "Nachricht, die prüft, ob die Gegenseite noch da ist.",
            "Сообщение, которое проверяет, что другая сторона ещё на связи.",
        ],
    ),
    (
        "tls.handshake.data",
        [
            "Content of the handshake message, not decoded.",
            "Contenu du message d'ouverture, non décodé.",
            "Contenido del mensaje de negociación, sin decodificar.",
            "Inhalt der Handshake-Nachricht, nicht dekodiert.",
            "Содержимое сообщения рукопожатия, не декодировано.",
        ],
    ),
    (
        "tls.handshake.opaque",
        [
            "Handshake bytes that are encrypted or that continue an earlier message.",
            "Octets de l'échange d'ouverture, chiffrés ou qui continuent un message précédent.",
            "Bytes de la negociación que están cifrados o que continúan un mensaje anterior.",
            "Handshake-Bytes, die verschlüsselt sind oder eine frühere Nachricht fortsetzen.",
            "Байты рукопожатия, которые зашифрованы или продолжают предыдущее сообщение.",
        ],
    ),
    (
        "tls.handshake.extension.list_length",
        [
            "Size of the list held by the extension, in bytes.",
            "Taille de la liste contenue dans l'extension, en octets.",
            "Tamaño de la lista que contiene la extensión, en bytes.",
            "Größe der in der Erweiterung enthaltenen Liste, in Bytes.",
            "Размер списка внутри расширения, в байтах.",
        ],
    ),
    (
        "tls.handshake.extensions_key_share",
        [
            "Public key sent to agree on the session keys.",
            "Clé publique envoyée pour convenir des clés de la session.",
            "Clave pública enviada para acordar las claves de la sesión.",
            "Öffentlicher Schlüssel, gesendet, um die Schlüssel der Sitzung zu vereinbaren.",
            "Открытый ключ, отправленный для согласования ключей сеанса.",
        ],
    ),
    (
        "tls.handshake.extensions_key_share_key_exchange_length",
        [
            "Length of the public key in bytes.",
            "Longueur de la clé publique en octets.",
            "Longitud de la clave pública en bytes.",
            "Länge des öffentlichen Schlüssels in Bytes.",
            "Длина открытого ключа в байтах.",
        ],
    ),
    (
        "tls.handshake.extensions_key_share_key_exchange",
        [
            "Public key; it can be seen by all without weakening the session.",
            "Clé publique\u{a0}; elle peut être vue de tous sans affaiblir la session.",
            "Clave pública; todos pueden verla sin que eso debilite la sesión.",
            "Öffentlicher Schlüssel; jeder darf ihn sehen, ohne dass das die Sitzung schwächt.",
            "Открытый ключ; его могут видеть все, и это не ослабляет защиту сеанса.",
        ],
    ),
    // QUIC
    (
        "quic.header_form",
        [
            "Says whether the header is long (1, while connecting) or short (0, afterwards).",
            "Indique si l'en-tête est long (1, pendant la connexion) ou court (0, ensuite).",
            "Indica si la cabecera es larga (1, durante la conexión) o corta (0, después).",
            "Gibt an, ob der Header lang (1, beim Verbindungsaufbau) oder kurz (0, danach) ist.",
            "Показывает, длинный ли заголовок (1, при подключении) или короткий (0, после него).",
        ],
    ),
    (
        "quic.fixed_bit",
        [
            "Bit normally set to 1, which helps to recognize QUIC.",
            "Bit normalement à 1, qui aide à reconnaître QUIC.",
            "Bit que normalmente vale 1 y ayuda a reconocer QUIC.",
            "Bit, das normalerweise 1 ist und hilft, QUIC zu erkennen.",
            "Бит, обычно равный 1, который помогает распознать QUIC.",
        ],
    ),
    (
        "quic.long",
        [
            "Long header, used while the connection is being set up.",
            "En-tête long, utilisé pendant l'établissement de la connexion.",
            "Cabecera larga, usada mientras se establece la conexión.",
            "Langer Header, verwendet während des Verbindungsaufbaus.",
            "Длинный заголовок, используется во время установки соединения.",
        ],
    ),
    (
        "quic.long.packet_type",
        [
            "Step of the connection: 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry in version 1.",
            "Étape de la connexion\u{a0}: 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry dans la version 1.",
            "Etapa de la conexión: 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry en la versión 1.",
            "Schritt der Verbindung: 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry in Version 1.",
            "Шаг соединения: 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry в версии 1.",
        ],
    ),
    (
        "quic.long.reserved",
        [
            "Reserved bits, hidden by header protection.",
            "Bits réservés, masqués par la protection de l'en-tête.",
            "Bits reservados, ocultos por la protección de la cabecera.",
            "Reservierte Bits, durch den Header-Schutz verborgen.",
            "Зарезервированные биты, скрытые защитой заголовка.",
        ],
    ),
    (
        "quic.short",
        [
            "Short header, used once the connection is set up.",
            "En-tête court, utilisé une fois la connexion établie.",
            "Cabecera corta, usada una vez establecida la conexión.",
            "Kurzer Header, verwendet, sobald die Verbindung steht.",
            "Короткий заголовок, используется после установки соединения.",
        ],
    ),
    (
        "quic.version",
        [
            "Version of QUIC; 1 is the standard one, 0 announces a version negotiation.",
            "Version de QUIC\u{a0}; 1 est la version normalisée, 0 annonce une négociation de version.",
            "Versión de QUIC; 1 es la versión estándar, 0 anuncia una negociación de versión.",
            "Version von QUIC; 1 ist die standardisierte, 0 kündigt eine Versionsaushandlung an.",
            "Версия QUIC; 1 — стандартная, 0 сообщает о согласовании версии.",
        ],
    ),
    (
        "quic.supported_version",
        [
            "QUIC version the server accepts.",
            "Version de QUIC acceptée par le serveur.",
            "Versión de QUIC que acepta el servidor.",
            "QUIC-Version, die der Server akzeptiert.",
            "Версия QUIC, которую принимает сервер.",
        ],
    ),
    (
        "quic.dcil",
        [
            "Length of the destination connection ID in bytes.",
            "Longueur de l'identifiant de connexion de destination en octets.",
            "Longitud del identificador de conexión de destino en bytes.",
            "Länge der Ziel-Verbindungskennung in Bytes.",
            "Длина идентификатора соединения получателя в байтах.",
        ],
    ),
    (
        "quic.dcid",
        [
            "Connection identifier chosen by the receiver; it lets the connection survive a change of address.",
            "Identifiant de connexion choisi par le destinataire\u{a0}; il permet à la connexion de survivre à un changement d'adresse.",
            "Identificador de conexión elegido por el receptor; permite que la conexión sobreviva a un cambio de dirección.",
            "Vom Empfänger gewählte Verbindungskennung; dank ihr übersteht die Verbindung einen Adresswechsel.",
            "Идентификатор соединения, выбранный получателем; благодаря ему соединение переживает смену адреса.",
        ],
    ),
    (
        "quic.scil",
        [
            "Length of the source connection ID in bytes.",
            "Longueur de l'identifiant de connexion source en octets.",
            "Longitud del identificador de conexión de origen en bytes.",
            "Länge der Quell-Verbindungskennung in Bytes.",
            "Длина идентификатора соединения отправителя в байтах.",
        ],
    ),
    (
        "quic.scid",
        [
            "Connection identifier chosen by the sender.",
            "Identifiant de connexion choisi par l'émetteur.",
            "Identificador de conexión elegido por el emisor.",
            "Vom Absender gewählte Verbindungskennung.",
            "Идентификатор соединения, выбранный отправителем.",
        ],
    ),
    (
        "quic.token_length",
        [
            "Length of the token in bytes.",
            "Longueur du jeton en octets.",
            "Longitud del token en bytes.",
            "Länge des Tokens in Bytes.",
            "Длина токена в байтах.",
        ],
    ),
    (
        "quic.token",
        [
            "Token by which the client proves that it owns its address.",
            "Jeton par lequel le client prouve que son adresse est bien la sienne.",
            "Token con el que el cliente demuestra que su dirección es realmente suya.",
            "Token, mit dem der Client nachweist, dass ihm seine Adresse gehört.",
            "Токен, которым клиент подтверждает, что адрес действительно его.",
        ],
    ),
    (
        "quic.retry_token",
        [
            "Token the client must send back to prove its address.",
            "Jeton que le client doit renvoyer pour prouver son adresse.",
            "Token que el cliente debe devolver para demostrar su dirección.",
            "Token, das der Client zurücksenden muss, um seine Adresse nachzuweisen.",
            "Токен, который клиент должен вернуть, чтобы подтвердить свой адрес.",
        ],
    ),
    (
        "quic.retry_integrity_tag",
        [
            "Code that detects damage in the Retry message.",
            "Code qui détecte une altération du message Retry.",
            "Código que detecta daños en el mensaje Retry.",
            "Code, der Beschädigungen der Retry-Nachricht erkennt.",
            "Код, который выявляет повреждение сообщения Retry.",
        ],
    ),
    (
        "quic.length",
        [
            "Number of bytes left in this QUIC packet.",
            "Nombre d'octets restants dans ce paquet QUIC.",
            "Número de bytes que quedan en este paquete QUIC.",
            "Anzahl der verbleibenden Bytes in diesem QUIC-Paket.",
            "Число байтов, оставшихся в этом пакете QUIC.",
        ],
    ),
    (
        "quic.packet_number",
        [
            "Number of the packet, hidden by header protection.",
            "Numéro du paquet, masqué par la protection de l'en-tête.",
            "Número del paquete, oculto por la protección de la cabecera.",
            "Nummer des Pakets, durch den Header-Schutz verborgen.",
            "Номер пакета, скрытый защитой заголовка.",
        ],
    ),
    (
        "quic.packet_number_length",
        [
            "Size of the packet number, hidden by header protection.",
            "Taille du numéro de paquet, masquée par la protection de l'en-tête.",
            "Tamaño del número de paquete, oculto por la protección de la cabecera.",
            "Größe der Paketnummer, durch den Header-Schutz verborgen.",
            "Размер номера пакета, скрытый защитой заголовка.",
        ],
    ),
    (
        "quic.spin_bit",
        [
            "Bit that may alternate to let the network measure the delay.",
            "Bit qui peut alterner pour permettre au réseau de mesurer le délai.",
            "Bit que puede alternar para que la red mida el retardo.",
            "Bit, das wechseln kann, damit das Netz die Verzögerung messen kann.",
            "Бит, который может чередоваться, чтобы сеть могла измерить задержку.",
        ],
    ),
    (
        "quic.key_phase",
        [
            "Shows a change of encryption keys, hidden by header protection.",
            "Signale un changement de clés de chiffrement, masqué par la protection de l'en-tête.",
            "Indica un cambio de claves de cifrado, oculto por la protección de la cabecera.",
            "Zeigt einen Wechsel der Schlüssel an, durch den Header-Schutz verborgen.",
            "Указывает на смену ключей шифрования; скрыт защитой заголовка.",
        ],
    ),
    (
        "quic.payload",
        [
            "Encrypted content of the packet.",
            "Contenu chiffré du paquet.",
            "Contenido cifrado del paquete.",
            "Verschlüsselter Inhalt des Pakets.",
            "Зашифрованное содержимое пакета.",
        ],
    ),
    (
        "quic.remaining_payload",
        [
            "Encrypted content of the packet.",
            "Contenu chiffré du paquet.",
            "Contenido cifrado del paquete.",
            "Verschlüsselter Inhalt des Pakets.",
            "Зашифрованное содержимое пакета.",
        ],
    ),
    (
        "quic.packet",
        [
            "One QUIC packet; a datagram may hold several.",
            "Un paquet QUIC\u{a0}; un datagramme peut en contenir plusieurs.",
            "Un paquete QUIC; un datagrama puede contener varios.",
            "Ein QUIC-Paket; ein Datagramm kann mehrere enthalten.",
            "Один пакет QUIC; в датаграмме их может быть несколько.",
        ],
    ),
    (
        "quic.long.packet_type_v2",
        [
            "Step of the connection in QUIC version 2, whose numbers differ from version 1.",
            "Étape de la connexion dans la version 2 de QUIC, dont les numéros diffèrent de la version 1.",
            "Etapa de la conexión en la versión 2 de QUIC, cuyos números difieren de los de la versión 1.",
            "Schritt der Verbindung in QUIC-Version 2, deren Nummern von Version 1 abweichen.",
            "Шаг соединения в версии 2 протокола QUIC, где номера отличаются от версии 1.",
        ],
    ),
    (
        "quic.protected",
        [
            "Packet number and content, encrypted.",
            "Numéro du paquet et contenu, chiffrés.",
            "Número de paquete y contenido, cifrados.",
            "Paketnummer und Inhalt, verschlüsselt.",
            "Номер пакета и содержимое в зашифрованном виде.",
        ],
    ),
    (
        "quic.version_specific",
        [
            "Data whose meaning depends on a version octetry does not know.",
            "Données dont le sens dépend d'une version qu'octetry ne connaît pas.",
            "Datos cuyo significado depende de una versión que octetry no conoce.",
            "Daten, deren Bedeutung von einer Version abhängt, die octetry nicht kennt.",
            "Данные, смысл которых зависит от версии, неизвестной octetry.",
        ],
    ),
];
