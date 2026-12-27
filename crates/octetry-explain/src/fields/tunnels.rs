//! Tunnels: WireGuard, VXLAN and GRE.

use super::Entry;

pub(super) static ENTRIES: &[Entry] = &[
    (
        "wg.type",
        [
            "Role of the message: opening a session, or carrying encrypted data.",
            "Rôle du message\u{a0}: ouvrir une session, ou transporter des données chiffrées.",
            "Función del mensaje: abrir una sesión o transportar datos cifrados.",
            "Aufgabe der Nachricht: eine Sitzung öffnen oder verschlüsselte Daten übertragen.",
            "Назначение сообщения: открыть сеанс или передать зашифрованные данные.",
        ],
    ),
    (
        "wg.sender",
        [
            "Number that the sender chose to recognize this session.",
            "Numéro choisi par l'émetteur pour reconnaître cette session.",
            "Número elegido por el emisor para reconocer esta sesión.",
            "Nummer, an der der Absender diese Sitzung erkennt.",
            "Номер, по которому отправитель узнаёт этот сеанс.",
        ],
    ),
    (
        "wg.receiver",
        [
            "Number that the receiver chose to recognize this session.",
            "Numéro choisi par le destinataire pour reconnaître cette session.",
            "Número elegido por el destinatario para reconocer esta sesión.",
            "Nummer, an der der Empfänger diese Sitzung erkennt.",
            "Номер, по которому получатель узнаёт этот сеанс.",
        ],
    ),
    (
        "wg.ephemeral",
        [
            "Temporary public key, used for this session only.",
            "Clé publique temporaire, utilisée pour cette session seulement.",
            "Clave pública temporal, usada solo en esta sesión.",
            "Vorübergehender öffentlicher Schlüssel, nur für diese Sitzung.",
            "Временный открытый ключ, только для этого сеанса.",
        ],
    ),
    (
        "wg.encrypted_static",
        [
            "Public key that identifies the sender, encrypted so that only the other end can read it.",
            "Clé publique qui identifie l'émetteur, chiffrée pour que seul l'autre côté puisse la lire.",
            "Clave pública que identifica al emisor, cifrada para que solo el otro extremo pueda leerla.",
            "Öffentlicher Schlüssel, der den Absender ausweist; nur die Gegenseite kann ihn lesen.",
            "Открытый ключ отправителя; прочитать его может только другая сторона.",
        ],
    ),
    (
        "wg.encrypted_timestamp",
        [
            "Time of the message, encrypted. It stops an old message from being replayed.",
            "Heure du message, chiffrée. Elle empêche de rejouer un ancien message.",
            "Hora del mensaje, cifrada. Impide reutilizar un mensaje antiguo.",
            "Zeitpunkt der Nachricht, verschlüsselt. Verhindert, dass eine alte Nachricht erneut gesendet wird.",
            "Время сообщения в зашифрованном виде. Не даёт повторно отправить старое сообщение.",
        ],
    ),
    (
        "wg.encrypted_empty",
        [
            "Encrypted empty content, which proves that the answer comes from the right machine.",
            "Contenu vide chiffré, qui prouve que la réponse vient de la bonne machine.",
            "Contenido vacío cifrado, que demuestra que la respuesta viene del equipo correcto.",
            "Verschlüsselter leerer Inhalt; er beweist, dass die Antwort vom richtigen Gerät kommt.",
            "Зашифрованное пустое содержимое: доказывает, что ответ пришёл от нужного устройства.",
        ],
    ),
    (
        "wg.mac1",
        [
            "Code showing that the sender knows the public key of the receiver.",
            "Code montrant que l'émetteur connaît la clé publique du destinataire.",
            "Código que muestra que el emisor conoce la clave pública del destinatario.",
            "Code, der zeigt, dass der Absender den öffentlichen Schlüssel des Empfängers kennt.",
            "Код, показывающий, что отправитель знает открытый ключ получателя.",
        ],
    ),
    (
        "wg.mac2",
        [
            "Second code, used only when the receiver is overloaded. Zero the rest of the time.",
            "Second code, utilisé seulement quand le destinataire est surchargé. Zéro le reste du temps.",
            "Segundo código, usado solo cuando el destinatario está sobrecargado. Cero el resto del tiempo.",
            "Zweiter Code, nur bei überlastetem Empfänger verwendet. Sonst null.",
            "Второй код, нужен только при перегрузке получателя. В остальное время — ноль.",
        ],
    ),
    (
        "wg.nonce",
        [
            "Random number used once to encrypt the cookie.",
            "Nombre aléatoire utilisé une seule fois pour chiffrer le cookie.",
            "Número aleatorio usado una sola vez para cifrar la cookie.",
            "Zufallszahl, einmal zum Verschlüsseln des Cookies verwendet.",
            "Случайное число, один раз используемое для шифрования cookie.",
        ],
    ),
    (
        "wg.encrypted_cookie",
        [
            "Value that the other end must send back to prove its address, encrypted.",
            "Valeur que l'autre côté doit renvoyer pour prouver son adresse, chiffrée.",
            "Valor que el otro extremo debe devolver para demostrar su dirección, cifrado.",
            "Wert, den die Gegenseite zum Nachweis ihrer Adresse zurücksenden muss, verschlüsselt.",
            "Значение, которое другая сторона должна вернуть, чтобы подтвердить адрес; зашифровано.",
        ],
    ),
    (
        "wg.counter",
        [
            "Number of this message in the session. It increases each time.",
            "Numéro de ce message dans la session. Il augmente à chaque fois.",
            "Número de este mensaje en la sesión. Aumenta cada vez.",
            "Nummer dieser Nachricht in der Sitzung. Sie steigt jedes Mal.",
            "Номер сообщения в сеансе. Каждый раз увеличивается.",
        ],
    ),
    (
        "wg.keepalive",
        [
            "True if the message carries nothing and only keeps the tunnel open.",
            "Vrai si le message ne transporte rien et sert seulement à garder le tunnel ouvert.",
            "Verdadero si el mensaje no transporta nada y solo mantiene abierto el túnel.",
            "Wahr, wenn die Nachricht nichts enthält und nur den Tunnel offen hält.",
            "Истина, если сообщение пустое и лишь поддерживает туннель открытым.",
        ],
    ),
    (
        "vxlan.flags",
        [
            "Options of the header. Only one is defined by the standard.",
            "Options de l'en-tête. La norme n'en définit qu'une.",
            "Opciones de la cabecera. La norma solo define una.",
            "Optionen des Headers. Der Standard legt nur eine fest.",
            "Параметры заголовка. Стандарт определяет только один.",
        ],
    ),
    (
        "vxlan.flag_i",
        [
            "True if the number of the virtual network is valid. It always should be.",
            "Vrai si le numéro du réseau virtuel est valable. Il devrait toujours l'être.",
            "Verdadero si el número de la red virtual es válido. Siempre debería serlo.",
            "Wahr, wenn die Nummer des virtuellen Netzes gültig ist. Das sollte immer so sein.",
            "Истина, если номер виртуальной сети действителен. Так должно быть всегда.",
        ],
    ),
    (
        "vxlan.vni",
        [
            "Number of the virtual network that the frame belongs to.",
            "Numéro du réseau virtuel auquel appartient la trame.",
            "Número de la red virtual a la que pertenece la trama.",
            "Nummer des virtuellen Netzes, zu dem der Frame gehört.",
            "Номер виртуальной сети, которой принадлежит кадр.",
        ],
    ),
    (
        "gre.flags_and_version",
        [
            "Says which optional parts the header has, and its version.",
            "Indique quelles parties facultatives contient l'en-tête, et sa version.",
            "Indica qué partes opcionales tiene la cabecera y su versión.",
            "Gibt an, welche optionalen Teile der Header hat, und seine Version.",
            "Показывает, какие необязательные части есть в заголовке, и его версию.",
        ],
    ),
    (
        "gre.flags.checksum",
        [
            "True if the header has a checksum.",
            "Vrai si l'en-tête contient une somme de contrôle.",
            "Verdadero si la cabecera tiene una suma de comprobación.",
            "Wahr, wenn der Header eine Prüfsumme hat.",
            "Истина, если в заголовке есть контрольная сумма.",
        ],
    ),
    (
        "gre.flags.routing",
        [
            "True if the header imposes a path. This option was removed from the standard.",
            "Vrai si l'en-tête impose un chemin. Cette option a été retirée de la norme.",
            "Verdadero si la cabecera impone una ruta. Esta opción se eliminó de la norma.",
            "Wahr, wenn der Header einen Weg vorgibt. Diese Option wurde aus dem Standard entfernt.",
            "Истина, если заголовок задаёт маршрут. Этот параметр убран из стандарта.",
        ],
    ),
    (
        "gre.flags.key",
        [
            "True if the header has a key.",
            "Vrai si l'en-tête contient une clé.",
            "Verdadero si la cabecera tiene una clave.",
            "Wahr, wenn der Header einen Schlüssel hat.",
            "Истина, если в заголовке есть ключ.",
        ],
    ),
    (
        "gre.flags.sequence_number",
        [
            "True if the packets are numbered.",
            "Vrai si les paquets sont numérotés.",
            "Verdadero si los paquetes están numerados.",
            "Wahr, wenn die Pakete nummeriert sind.",
            "Истина, если пакеты пронумерованы.",
        ],
    ),
    (
        "gre.flags.ack",
        [
            "True if the header confirms received packets.",
            "Vrai si l'en-tête confirme des paquets reçus.",
            "Verdadero si la cabecera confirma paquetes recibidos.",
            "Wahr, wenn der Header empfangene Pakete bestätigt.",
            "Истина, если заголовок подтверждает полученные пакеты.",
        ],
    ),
    (
        "gre.flags.version",
        [
            "Version of GRE: 0 is the usual one, 1 is used by PPTP connections.",
            "Version de GRE\u{a0}: 0 est la version habituelle, 1 sert aux connexions PPTP.",
            "Versión de GRE: 0 es la habitual, 1 la usan las conexiones PPTP.",
            "GRE-Version: 0 ist die übliche, 1 wird für PPTP-Verbindungen verwendet.",
            "Версия GRE: обычно 0; версию 1 используют соединения PPTP.",
        ],
    ),
    (
        "gre.proto",
        [
            "Kind of packet carried in the tunnel.",
            "Type de paquet transporté dans le tunnel.",
            "Tipo de paquete transportado en el túnel.",
            "Art des Pakets im Tunnel.",
            "Тип пакета внутри туннеля.",
        ],
    ),
    (
        "gre.checksum",
        [
            "Detects damage to the header and to the packet carried.",
            "Détecte une altération de l'en-tête et du paquet transporté.",
            "Detecta daños en la cabecera y en el paquete transportado.",
            "Erkennt Schäden am Header und am enthaltenen Paket.",
            "Позволяет обнаружить повреждение заголовка и вложенного пакета.",
        ],
    ),
    (
        "gre.checksum.status",
        [
            "Result of the check made by octetry.",
            "Résultat de la vérification faite par octetry.",
            "Resultado de la comprobación hecha por octetry.",
            "Ergebnis der Prüfung durch octetry.",
            "Результат проверки, выполненной octetry.",
        ],
    ),
    (
        "gre.key",
        [
            "Number that tells apart several tunnels between the same machines. It is not a secret.",
            "Numéro qui distingue plusieurs tunnels entre les mêmes machines. Ce n'est pas un secret.",
            "Número que distingue varios túneles entre los mismos equipos. No es un secreto.",
            "Nummer, die mehrere Tunnel zwischen denselben Geräten unterscheidet. Kein Geheimnis.",
            "Номер, который различает туннели между одними и теми же устройствами. Это не секрет.",
        ],
    ),
    (
        "gre.key.payload_length",
        [
            "Size of the packet carried, in bytes.",
            "Taille du paquet transporté, en octets.",
            "Tamaño del paquete transportado, en bytes.",
            "Größe des enthaltenen Pakets in Byte.",
            "Размер вложенного пакета в байтах.",
        ],
    ),
    (
        "gre.key.call_id",
        [
            "Number of the PPTP connection that the packet belongs to.",
            "Numéro de la connexion PPTP à laquelle appartient le paquet.",
            "Número de la conexión PPTP a la que pertenece el paquete.",
            "Nummer der PPTP-Verbindung, zu der das Paket gehört.",
            "Номер соединения PPTP, которому принадлежит пакет.",
        ],
    ),
    (
        "gre.sequence_number",
        [
            "Number of this packet in the tunnel. It shows losses and packets out of order.",
            "Numéro de ce paquet dans le tunnel. Il révèle les pertes et les paquets dans le désordre.",
            "Número de este paquete en el túnel. Revela pérdidas y paquetes desordenados.",
            "Nummer dieses Pakets im Tunnel. Zeigt Verluste und falsche Reihenfolge.",
            "Номер пакета в туннеле. Показывает потери и нарушение порядка.",
        ],
    ),
    (
        "gre.ack_number",
        [
            "Highest number received from the other end.",
            "Plus grand numéro reçu de l'autre côté.",
            "Número más alto recibido del otro extremo.",
            "Höchste von der Gegenseite empfangene Nummer.",
            "Наибольший номер, полученный от другой стороны.",
        ],
    ),
];
