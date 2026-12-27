//! Protocols of the local network: time, multicast groups and discovery of devices.

use super::Entry;

pub(super) static ENTRIES: &[Entry] = &[
    // NTP
    (
        "ntp.flags.li",
        [
            "Announces a leap second, or says that the clock is not set.",
            "Annonce une seconde intercalaire, ou indique que l'horloge n'est pas à l'heure.",
            "Anuncia un segundo intercalar, o indica que el reloj no está en hora.",
            "Kündigt eine Schaltsekunde an oder sagt, dass die Uhr nicht gestellt ist.",
            "Предупреждает о високосной секунде или сообщает, что часы не выставлены.",
        ],
    ),
    (
        "ntp.flags.vn",
        [
            "Version of NTP; 4 is the current one.",
            "Version de NTP\u{a0}; la 4 est l'actuelle.",
            "Versión de NTP; la 4 es la actual.",
            "NTP-Version; aktuell ist 4.",
            "Версия NTP; текущая — 4.",
        ],
    ),
    (
        "ntp.flags.mode",
        [
            "Role of the sender: client asking for the time, or server giving it.",
            "Rôle de l'émetteur\u{a0}: client qui demande l'heure, ou serveur qui la donne.",
            "Papel del emisor: cliente que pide la hora o servidor que la da.",
            "Rolle des Absenders: Client, der nach der Uhrzeit fragt, oder Server, der sie nennt.",
            "Роль отправителя: клиент, который спрашивает время, или сервер, который его сообщает.",
        ],
    ),
    (
        "ntp.stratum",
        [
            "Distance to a reference clock: 1 is connected to it directly, 16 means not synchronized.",
            "Distance jusqu'à une horloge de référence\u{a0}: 1 y est relié directement, 16 signifie non synchronisé.",
            "Distancia a un reloj de referencia: 1 está conectado a él directamente, 16 significa no sincronizado.",
            "Abstand zu einer Referenzuhr: 1 ist direkt mit ihr verbunden, 16 bedeutet nicht synchronisiert.",
            "Расстояние до эталонных часов: 1 — связь напрямую, 16 — нет синхронизации.",
        ],
    ),
    (
        "ntp.ppoll",
        [
            "Longest interval between two requests, as a power of two: 6 means 64 seconds.",
            "Intervalle maximal entre deux demandes, en puissance de deux\u{a0}: 6 signifie 64 secondes.",
            "Intervalo máximo entre dos peticiones, como potencia de dos: 6 significa 64 segundos.",
            "Größter Abstand zwischen zwei Anfragen als Zweierpotenz: 6 bedeutet 64 Sekunden.",
            "Наибольший промежуток между запросами как степень двойки: 6 означает 64 секунды.",
        ],
    ),
    (
        "ntp.precision",
        [
            "Precision of the sender's clock, as a power of two: -20 is about one microsecond.",
            "Précision de l'horloge de l'émetteur, en puissance de deux\u{a0}: -20 vaut environ une microseconde.",
            "Precisión del reloj del emisor, como potencia de dos: -20 es alrededor de un microsegundo.",
            "Genauigkeit der Uhr des Absenders als Zweierpotenz: -20 ist etwa eine Mikrosekunde.",
            "Точность часов отправителя как степень двойки: -20 — около одной микросекунды.",
        ],
    ),
    (
        "ntp.rootdelay",
        [
            "Round trip time between the sender and its reference clock.",
            "Temps d'aller-retour entre l'émetteur et son horloge de référence.",
            "Tiempo de ida y vuelta entre el emisor y su reloj de referencia.",
            "Umlaufzeit zwischen dem Absender und seiner Referenzuhr.",
            "Время пути туда и обратно между отправителем и его эталонными часами.",
        ],
    ),
    (
        "ntp.rootdispersion",
        [
            "Largest error the sender expects relative to its reference clock.",
            "Erreur maximale que l'émetteur estime avoir par rapport à son horloge de référence.",
            "Error máximo que el emisor estima respecto a su reloj de referencia.",
            "Größter Fehler, den der Absender gegenüber seiner Referenzuhr erwartet.",
            "Наибольшая ошибка относительно эталонных часов по оценке отправителя.",
        ],
    ),
    (
        "ntp.refid",
        [
            "Clock that the sender follows: a code such as GPS at stratum 1, otherwise a value that identifies a server.",
            "Horloge suivie par l'émetteur\u{a0}: un code comme GPS à la strate 1, sinon une valeur qui identifie un serveur.",
            "Reloj que sigue el emisor: un código como GPS en el estrato 1, si no un valor que identifica un servidor.",
            "Uhr, der der Absender folgt: bei Stratum 1 ein Kürzel wie GPS, sonst ein Wert, der einen Server kennzeichnet.",
            "Часы, на которые ориентируется отправитель: код вроде GPS на уровне 1, иначе значение, обозначающее сервер.",
        ],
    ),
    (
        "ntp.refid.code",
        [
            "Kind of reference clock, such as GPS. At stratum 0, reason why the server refuses, such as RATE for too many requests.",
            "Type d'horloge de référence, comme GPS. À la strate 0, raison du refus du serveur, comme RATE pour trop de demandes.",
            "Tipo de reloj de referencia, como GPS. En el estrato 0, motivo del rechazo del servidor, como RATE por demasiadas peticiones.",
            "Art der Referenzuhr, etwa GPS. Bei Stratum 0 der Grund, warum der Server ablehnt, etwa RATE bei zu vielen Anfragen.",
            "Вид эталонных часов, например GPS. На уровне 0 — причина отказа сервера, например RATE при слишком частых запросах.",
        ],
    ),
    (
        "ntp.reftime",
        [
            "Last time the sender's clock was set.",
            "Dernière fois que l'horloge de l'émetteur a été mise à l'heure.",
            "Última vez que se puso en hora el reloj del emisor.",
            "Zeitpunkt, zu dem die Uhr des Absenders zuletzt gestellt wurde.",
            "Когда часы отправителя выставлялись в последний раз.",
        ],
    ),
    (
        "ntp.org",
        [
            "Time at which the request left the client, copied by the server.",
            "Heure de départ de la demande chez le client, recopiée par le serveur.",
            "Hora a la que la petición salió del cliente, copiada por el servidor.",
            "Zeitpunkt, zu dem die Anfrage den Client verließ, vom Server übernommen.",
            "Время отправки запроса клиентом, скопированное сервером.",
        ],
    ),
    (
        "ntp.rec",
        [
            "Time at which the request reached the server.",
            "Heure d'arrivée de la demande chez le serveur.",
            "Hora a la que la petición llegó al servidor.",
            "Zeitpunkt, zu dem die Anfrage beim Server ankam.",
            "Время прихода запроса на сервер.",
        ],
    ),
    (
        "ntp.xmt",
        [
            "Time at which this message left. Recent clients put a random value here for privacy.",
            "Heure de départ de ce message. Les clients récents y mettent une valeur au hasard, par discrétion.",
            "Hora a la que salió este mensaje. Los clientes recientes ponen aquí un valor al azar, por privacidad.",
            "Zeitpunkt, zu dem diese Nachricht abging. Neuere Clients setzen hier zum Schutz der Privatsphäre einen Zufallswert ein.",
            "Время отправки этого сообщения. Новые клиенты ставят здесь случайное значение ради приватности.",
        ],
    ),
    // IGMP
    (
        "igmp.type",
        [
            "What the message does: question of a router, or answer of a device.",
            "Rôle du message\u{a0}: question d'un routeur ou réponse d'une machine.",
            "Función del mensaje: pregunta de un router o respuesta de un dispositivo.",
            "Zweck der Nachricht: Frage eines Routers oder Antwort eines Geräts.",
            "Назначение сообщения: вопрос маршрутизатора или ответ устройства.",
        ],
    ),
    (
        "igmp.max_resp",
        [
            "Time that devices have to answer, in tenths of a second. They wait a random part of it so as not to answer all at once.",
            "Délai dont disposent les machines pour répondre, en dixièmes de seconde. Elles en attendent une partie au hasard pour ne pas répondre toutes en même temps.",
            "Tiempo que tienen los dispositivos para responder, en décimas de segundo. Esperan una parte al azar para no responder todos a la vez.",
            "Zeit, die Geräte zum Antworten haben, in Zehntelsekunden. Sie warten einen zufälligen Teil davon, um nicht alle gleichzeitig zu antworten.",
            "Время на ответ в десятых долях секунды. Устройства ждут случайную его часть, чтобы не отвечать одновременно.",
        ],
    ),
    (
        "igmp.checksum",
        [
            "Value that reveals whether the message was damaged on the way.",
            "Valeur qui révèle si le message a été abîmé en route.",
            "Valor que revela si el mensaje se dañó por el camino.",
            "Wert, der zeigt, ob die Nachricht unterwegs beschädigt wurde.",
            "Значение, по которому видно, повредилось ли сообщение в пути.",
        ],
    ),
    (
        "igmp.checksum.status",
        [
            "Result of the check made by octetry. \"Unverified\" means that part of the message is missing.",
            "Résultat de la vérification faite par octetry. «\u{a0}Unverified\u{a0}» signifie qu'il manque une partie du message.",
            "Resultado de la comprobación hecha por octetry. «Unverified» significa que falta parte del mensaje.",
            "Ergebnis der Prüfung durch octetry. „Unverified“ bedeutet, dass ein Teil der Nachricht fehlt.",
            "Результат проверки в octetry. «Unverified» означает, что часть сообщения отсутствует.",
        ],
    ),
    (
        "igmp.maddr",
        [
            "Address of the group: what is sent to it reaches every device that joined.",
            "Adresse du groupe\u{a0}: ce qui lui est envoyé parvient à toutes les machines inscrites.",
            "Dirección del grupo: lo que se le envía llega a todos los dispositivos que se unieron.",
            "Adresse der Gruppe: Was an sie gesendet wird, erreicht jedes beigetretene Gerät.",
            "Адрес группы: отправленное на него получают все вступившие устройства.",
        ],
    ),
    (
        "igmp.s",
        [
            "Asks the other routers to keep their timers as they are.",
            "Demande aux autres routeurs de garder leurs minuteries telles quelles.",
            "Pide a los demás routers que mantengan sus temporizadores como están.",
            "Bittet die anderen Router, ihre Zeitgeber unverändert zu lassen.",
            "Просит другие маршрутизаторы не менять свои таймеры.",
        ],
    ),
    (
        "igmp.qrv",
        [
            "How many times messages are repeated in case some are lost.",
            "Nombre de répétitions des messages, au cas où certains se perdraient.",
            "Cuántas veces se repiten los mensajes por si se pierde alguno.",
            "Wie oft Nachrichten wiederholt werden, falls einige verloren gehen.",
            "Сколько раз сообщения повторяются на случай потерь.",
        ],
    ),
    (
        "igmp.qqic",
        [
            "Time between two general questions of the router.",
            "Temps entre deux questions générales du routeur.",
            "Tiempo entre dos preguntas generales del router.",
            "Zeit zwischen zwei allgemeinen Fragen des Routers.",
            "Время между двумя общими вопросами маршрутизатора.",
        ],
    ),
    (
        "igmp.num_src",
        [
            "Number of senders listed for this group.",
            "Nombre d'émetteurs listés pour ce groupe.",
            "Número de emisores indicados para este grupo.",
            "Anzahl der für diese Gruppe genannten Absender.",
            "Сколько отправителей указано для этой группы.",
        ],
    ),
    (
        "igmp.saddr",
        [
            "Sender that is accepted or refused for this group.",
            "Émetteur accepté ou refusé pour ce groupe.",
            "Emisor aceptado o rechazado para este grupo.",
            "Absender, der für diese Gruppe zugelassen oder abgelehnt wird.",
            "Отправитель, который принимается или отклоняется для этой группы.",
        ],
    ),
    (
        "igmp.num_grp_recs",
        [
            "Number of groups described in this message.",
            "Nombre de groupes décrits dans ce message.",
            "Número de grupos descritos en este mensaje.",
            "Anzahl der in dieser Nachricht beschriebenen Gruppen.",
            "Сколько групп описано в этом сообщении.",
        ],
    ),
    (
        "igmp.group_record",
        [
            "What the device wants to receive from one group.",
            "Ce que la machine veut recevoir d'un groupe.",
            "Lo que el dispositivo quiere recibir de un grupo.",
            "Was das Gerät von einer Gruppe empfangen möchte.",
            "Что устройство хочет получать от одной группы.",
        ],
    ),
    (
        "igmp.record_type",
        [
            "Which senders the device accepts. \"All sources except these\" with an empty list means that it joins the group.",
            "Émetteurs que la machine accepte. «\u{a0}All sources except these\u{a0}» avec une liste vide signifie qu'elle suit le groupe.",
            "Emisores que acepta el dispositivo. «All sources except these» con una lista vacía significa que sigue el grupo.",
            "Welche Absender das Gerät annimmt. „All sources except these“ mit leerer Liste bedeutet, dass es der Gruppe folgt.",
            "Каких отправителей принимает устройство. «All sources except these» с пустым списком означает, что оно следит за группой.",
        ],
    ),
    (
        "igmp.aux_data_len",
        [
            "Size of the additional data; normally zero.",
            "Taille des données supplémentaires\u{a0}; normalement zéro.",
            "Tamaño de los datos adicionales; normalmente cero.",
            "Größe der Zusatzdaten; normalerweise null.",
            "Размер дополнительных данных; обычно ноль.",
        ],
    ),
    (
        "igmp.aux_data",
        [
            "Additional data, which the standard leaves undefined.",
            "Données supplémentaires, que la norme ne définit pas.",
            "Datos adicionales, que el estándar no define.",
            "Zusatzdaten, die der Standard nicht festlegt.",
            "Дополнительные данные, которые стандарт не определяет.",
        ],
    ),
    // LLDP
    (
        "lldp.tlv.type",
        [
            "Kind of information in this part of the message.",
            "Type d'information contenue dans cette partie du message.",
            "Tipo de información de esta parte del mensaje.",
            "Art der Information in diesem Teil der Nachricht.",
            "Вид сведений в этой части сообщения.",
        ],
    ),
    (
        "lldp.tlv.len",
        [
            "Size of this part, in bytes.",
            "Taille de cette partie, en octets.",
            "Tamaño de esta parte, en bytes.",
            "Größe dieses Teils in Byte.",
            "Размер этой части в байтах.",
        ],
    ),
    (
        "lldp.chassis.subtype",
        [
            "How the device identifies itself: MAC address, name, network address.",
            "Façon dont l'appareil s'identifie\u{a0}: adresse MAC, nom, adresse réseau.",
            "Cómo se identifica el dispositivo: dirección MAC, nombre, dirección de red.",
            "Wie sich das Gerät ausweist: MAC-Adresse, Name, Netzwerkadresse.",
            "Как устройство себя обозначает: MAC-адрес, имя, сетевой адрес.",
        ],
    ),
    (
        "lldp.chassis.id",
        [
            "Identifier of the device that sends this message.",
            "Identifiant de l'appareil qui envoie ce message.",
            "Identificador del dispositivo que envía este mensaje.",
            "Kennung des Geräts, das diese Nachricht sendet.",
            "Идентификатор устройства, отправившего это сообщение.",
        ],
    ),
    (
        "lldp.chassis.id.mac",
        [
            "MAC address that identifies the whole device. The port may have another one.",
            "Adresse MAC qui identifie l'appareil entier. Le port peut en avoir une autre.",
            "Dirección MAC que identifica todo el dispositivo. El puerto puede tener otra.",
            "MAC-Adresse, die das ganze Gerät kennzeichnet. Der Port kann eine andere haben.",
            "MAC-адрес, обозначающий устройство целиком. У порта может быть другой.",
        ],
    ),
    (
        "lldp.port.subtype",
        [
            "How the port is identified: interface name, MAC address, local number.",
            "Façon dont le port est identifié\u{a0}: nom d'interface, adresse MAC, numéro local.",
            "Cómo se identifica el puerto: nombre de interfaz, dirección MAC, número local.",
            "Wie der Port gekennzeichnet ist: Schnittstellenname, MAC-Adresse, lokale Nummer.",
            "Как обозначен порт: имя интерфейса, MAC-адрес, местный номер.",
        ],
    ),
    (
        "lldp.port.id",
        [
            "Port of the device at the other end of the cable. This tells where a machine is plugged in.",
            "Port de l'appareil à l'autre bout du câble. Il indique où une machine est branchée.",
            "Puerto del dispositivo al otro extremo del cable. Indica dónde está conectado un equipo.",
            "Port des Geräts am anderen Ende des Kabels. Er zeigt, wo ein Rechner angeschlossen ist.",
            "Порт устройства на другом конце кабеля. По нему видно, куда подключён компьютер.",
        ],
    ),
    (
        "lldp.port.id.mac",
        [
            "MAC address of the port at the other end of the cable.",
            "Adresse MAC du port à l'autre bout du câble.",
            "Dirección MAC del puerto al otro extremo del cable.",
            "MAC-Adresse des Ports am anderen Ende des Kabels.",
            "MAC-адрес порта на другом конце кабеля.",
        ],
    ),
    (
        "lldp.time_to_live",
        [
            "How long to keep this information. Zero means that the device is leaving.",
            "Durée pendant laquelle garder ces informations. Zéro signifie que l'appareil s'en va.",
            "Cuánto tiempo conservar esta información. Cero significa que el dispositivo se va.",
            "Wie lange diese Angaben gelten. Null bedeutet, dass das Gerät sich abmeldet.",
            "Сколько хранить эти сведения. Ноль означает, что устройство уходит.",
        ],
    ),
    (
        "lldp.port.desc",
        [
            "Description of the port, often written by an administrator.",
            "Description du port, souvent écrite par un administrateur.",
            "Descripción del puerto, a menudo escrita por un administrador.",
            "Beschreibung des Ports, oft von einem Administrator verfasst.",
            "Описание порта, часто составленное администратором.",
        ],
    ),
    (
        "lldp.tlv.system.name",
        [
            "Name of the device.",
            "Nom de l'appareil.",
            "Nombre del dispositivo.",
            "Name des Geräts.",
            "Имя устройства.",
        ],
    ),
    (
        "lldp.tlv.system.desc",
        [
            "Model and software of the device, as it describes them.",
            "Modèle et logiciel de l'appareil, tels qu'il les décrit.",
            "Modelo y software del dispositivo, tal como él los describe.",
            "Modell und Software des Geräts nach eigener Angabe.",
            "Модель и программное обеспечение по описанию самого устройства.",
        ],
    ),
    (
        "lldp.tlv.system_cap",
        [
            "What the device is able to do, one bit per function.",
            "Ce que l'appareil sait faire, un bit par fonction.",
            "Lo que el dispositivo sabe hacer, un bit por función.",
            "Was das Gerät kann, ein Bit pro Funktion.",
            "Что умеет устройство: по одному биту на функцию.",
        ],
    ),
    (
        "lldp.tlv.enable_system_cap",
        [
            "Functions that are switched on, among those the device has.",
            "Fonctions activées, parmi celles que possède l'appareil.",
            "Funciones activadas, entre las que tiene el dispositivo.",
            "Eingeschaltete Funktionen unter denen, die das Gerät besitzt.",
            "Включённые функции из тех, что есть у устройства.",
        ],
    ),
    (
        "lldp.tlv.system_cap.bridge",
        [
            "The device links machines of the same network, like a switch.",
            "L'appareil relie les machines d'un même réseau, comme un switch.",
            "El dispositivo une equipos de la misma red, como un switch.",
            "Das Gerät verbindet Rechner desselben Netzes, wie ein Switch.",
            "Устройство соединяет компьютеры одной сети, как коммутатор.",
        ],
    ),
    (
        "lldp.tlv.system_cap.wlan_access_pt",
        [
            "The device provides Wi-Fi.",
            "L'appareil fournit du Wi-Fi.",
            "El dispositivo ofrece Wi-Fi.",
            "Das Gerät stellt WLAN bereit.",
            "Устройство раздаёт Wi-Fi.",
        ],
    ),
    (
        "lldp.tlv.system_cap.router",
        [
            "The device links several networks.",
            "L'appareil relie plusieurs réseaux.",
            "El dispositivo une varias redes.",
            "Das Gerät verbindet mehrere Netze.",
            "Устройство соединяет несколько сетей.",
        ],
    ),
    (
        "lldp.tlv.system_cap.telephone",
        [
            "The device is a telephone.",
            "L'appareil est un téléphone.",
            "El dispositivo es un teléfono.",
            "Das Gerät ist ein Telefon.",
            "Устройство является телефоном.",
        ],
    ),
    (
        "lldp.mgn.address.subtype",
        [
            "Kind of the address that follows.",
            "Type de l'adresse qui suit.",
            "Tipo de la dirección que sigue.",
            "Art der folgenden Adresse.",
            "Вид следующего адреса.",
        ],
    ),
    (
        "lldp.mgn.addr.ip4",
        [
            "IPv4 address used to configure the device.",
            "Adresse IPv4 qui sert à configurer l'appareil.",
            "Dirección IPv4 que sirve para configurar el dispositivo.",
            "IPv4-Adresse, über die das Gerät eingerichtet wird.",
            "Адрес IPv4 для настройки устройства.",
        ],
    ),
    (
        "lldp.mgn.addr.ip6",
        [
            "IPv6 address used to configure the device.",
            "Adresse IPv6 qui sert à configurer l'appareil.",
            "Dirección IPv6 que sirve para configurar el dispositivo.",
            "IPv6-Adresse, über die das Gerät eingerichtet wird.",
            "Адрес IPv6 для настройки устройства.",
        ],
    ),
    (
        "lldp.mgn.addr.hex",
        [
            "Address used to configure the device, of another kind than IP.",
            "Adresse qui sert à configurer l'appareil, d'un autre type qu'IP.",
            "Dirección que sirve para configurar el dispositivo, de un tipo distinto de IP.",
            "Adresse, über die das Gerät eingerichtet wird, aber keine IP-Adresse.",
            "Адрес для настройки устройства, отличный от IP.",
        ],
    ),
    (
        "lldp.mgn.interface.subtype",
        [
            "How the interface number below is counted.",
            "Façon dont est compté le numéro d'interface ci-dessous.",
            "Cómo se cuenta el número de interfaz de abajo.",
            "Wie die Schnittstellennummer darunter gezählt wird.",
            "Как отсчитывается номер интерфейса ниже.",
        ],
    ),
    (
        "lldp.mgn.interface.number",
        [
            "Interface through which this address is reached.",
            "Interface par laquelle on atteint cette adresse.",
            "Interfaz por la que se llega a esta dirección.",
            "Schnittstelle, über die diese Adresse erreichbar ist.",
            "Интерфейс, через который доступен этот адрес.",
        ],
    ),
    (
        "lldp.mgn.object.id",
        [
            "Identifier used by network management tools (SNMP).",
            "Identifiant utilisé par les outils d'administration réseau (SNMP).",
            "Identificador que usan las herramientas de gestión de red (SNMP).",
            "Kennung für Werkzeuge zur Netzwerkverwaltung (SNMP).",
            "Идентификатор для средств управления сетью (SNMP).",
        ],
    ),
    (
        "lldp.orgtlv.oui",
        [
            "Organization that defined this information, such as IEEE or a manufacturer.",
            "Organisme qui a défini cette information, comme l'IEEE ou un fabricant.",
            "Organización que definió esta información, como el IEEE o un fabricante.",
            "Organisation, die diese Angabe festgelegt hat, etwa IEEE oder ein Hersteller.",
            "Организация, которая определила эти сведения, например IEEE или производитель.",
        ],
    ),
    (
        "lldp.orgtlv.subtype",
        [
            "Kind of information, numbered by that organization.",
            "Type d'information, numéroté par cet organisme.",
            "Tipo de información, numerado por esa organización.",
            "Art der Angabe, von dieser Organisation nummeriert.",
            "Вид сведений по нумерации этой организации.",
        ],
    ),
    (
        "lldp.unknown_subtype",
        [
            "Content that octetry does not decode.",
            "Contenu qu'octetry ne décode pas.",
            "Contenido que octetry no decodifica.",
            "Inhalt, den octetry nicht dekodiert.",
            "Содержимое, которое octetry не разбирает.",
        ],
    ),
    // SSDP
    (
        "ssdp.start_line",
        [
            "First line, which says whether the message searches, announces or answers.",
            "Première ligne, qui dit si le message cherche, annonce ou répond.",
            "Primera línea, que dice si el mensaje busca, anuncia o responde.",
            "Erste Zeile; sie sagt, ob die Nachricht sucht, ankündigt oder antwortet.",
            "Первая строка: сообщение ищет, объявляет или отвечает.",
        ],
    ),
    (
        "ssdp.method",
        [
            "M-SEARCH looks for devices, NOTIFY announces one.",
            "M-SEARCH cherche des appareils, NOTIFY en annonce un.",
            "M-SEARCH busca dispositivos, NOTIFY anuncia uno.",
            "M-SEARCH sucht Geräte, NOTIFY kündigt eines an.",
            "M-SEARCH ищет устройства, NOTIFY объявляет об одном из них.",
        ],
    ),
    (
        "ssdp.response.code",
        [
            "Result of the search; 200 means that a device answers.",
            "Résultat de la recherche\u{a0}; 200 signifie qu'un appareil répond.",
            "Resultado de la búsqueda; 200 significa que un dispositivo responde.",
            "Ergebnis der Suche; 200 bedeutet, dass ein Gerät antwortet.",
            "Результат поиска; 200 означает, что устройство отвечает.",
        ],
    ),
    (
        "ssdp.header",
        [
            "One line of information about the search or the device.",
            "Une ligne d'information sur la recherche ou l'appareil.",
            "Una línea de información sobre la búsqueda o el dispositivo.",
            "Eine Zeile mit Angaben zur Suche oder zum Gerät.",
            "Строка со сведениями о поиске или об устройстве.",
        ],
    ),
    (
        "ssdp.header.name",
        [
            "Name of the information.",
            "Nom de l'information.",
            "Nombre de la información.",
            "Name der Angabe.",
            "Название сведений.",
        ],
    ),
    (
        "ssdp.header.value",
        [
            "Content of the information.",
            "Contenu de l'information.",
            "Contenido de la información.",
            "Inhalt der Angabe.",
            "Содержание сведений.",
        ],
    ),
    (
        "ssdp.st",
        [
            "Kind of device or service searched; ssdp:all means everything.",
            "Type d'appareil ou de service cherché\u{a0}; ssdp:all signifie tout.",
            "Tipo de dispositivo o servicio buscado; ssdp:all significa todo.",
            "Gesuchte Art von Gerät oder Dienst; ssdp:all bedeutet alles.",
            "Какое устройство или служба нужны; ssdp:all означает все.",
        ],
    ),
    (
        "ssdp.nt",
        [
            "Kind of device or service announced.",
            "Type d'appareil ou de service annoncé.",
            "Tipo de dispositivo o servicio anunciado.",
            "Angekündigte Art von Gerät oder Dienst.",
            "Вид объявленного устройства или службы.",
        ],
    ),
    (
        "ssdp.nts",
        [
            "ssdp:alive when the device is present, ssdp:byebye when it leaves.",
            "ssdp:alive quand l'appareil est présent, ssdp:byebye quand il s'en va.",
            "ssdp:alive cuando el dispositivo está presente, ssdp:byebye cuando se va.",
            "ssdp:alive, wenn das Gerät da ist, ssdp:byebye, wenn es sich abmeldet.",
            "ssdp:alive, если устройство на месте, ssdp:byebye, если оно уходит.",
        ],
    ),
    (
        "ssdp.usn",
        [
            "Name that identifies this device and this service, and stays the same after a restart.",
            "Nom qui identifie cet appareil et ce service, et reste le même après un redémarrage.",
            "Nombre que identifica este dispositivo y este servicio, y no cambia tras un reinicio.",
            "Name, der Gerät und Dienst kennzeichnet und nach einem Neustart gleich bleibt.",
            "Имя этого устройства и этой службы; после перезапуска не меняется.",
        ],
    ),
    (
        "ssdp.location",
        [
            "Address of a page where the device describes itself: name, model, functions.",
            "Adresse d'une page où l'appareil se décrit\u{a0}: nom, modèle, fonctions.",
            "Dirección de una página donde el dispositivo se describe: nombre, modelo, funciones.",
            "Adresse einer Seite, auf der sich das Gerät beschreibt: Name, Modell, Funktionen.",
            "Адрес страницы, где устройство описывает себя: имя, модель, функции.",
        ],
    ),
    (
        "ssdp.server",
        [
            "System and software of the device, as it announces them.",
            "Système et logiciel de l'appareil, tels qu'il les annonce.",
            "Sistema y software del dispositivo, tal como los anuncia.",
            "System und Software des Geräts nach eigener Angabe.",
            "Система и программы устройства, как оно их объявляет.",
        ],
    ),
    (
        "ssdp.mx",
        [
            "Time that devices have to answer. They wait a random part of it so as not to answer all at once.",
            "Délai dont disposent les appareils pour répondre. Ils en attendent une partie au hasard pour ne pas répondre tous en même temps.",
            "Tiempo que tienen los dispositivos para responder. Esperan una parte al azar para no responder todos a la vez.",
            "Zeit, die Geräte zum Antworten haben. Sie warten einen zufälligen Teil davon, um nicht alle gleichzeitig zu antworten.",
            "Время на ответ. Устройства ждут случайную его часть, чтобы не отвечать одновременно.",
        ],
    ),
];
