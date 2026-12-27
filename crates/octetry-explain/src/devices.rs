//! What calls, shared files, connected objects and network equipment do.

use crate::local::{Ends, Texts};
use crate::lookup::{address, field, number, quote, text};
use crate::{Lang, say};
use octetry_core::LayerView;

pub(crate) fn describe(
    name: &str,
    layer: LayerView<'_>,
    ends: Ends<'_>,
    lang: Lang,
) -> Option<Texts> {
    match name {
        "stun" => stun(layer, ends, lang),
        "rtp" => {
            let (src, dst) = ends;
            // The last field of the fixed header.
            number(layer, "rtp.ssrc")?;
            Some((
                say!(
                    lang,
                    "Sends sound or video",
                    "Envoie du son ou de la vidéo",
                    "Envía sonido o vídeo",
                    "Sendet Ton oder Bild",
                    "Отправляет звук или видео"
                ),
                say!(
                    lang,
                    "{src} sends a piece of sound or video to {dst}, in real time (RTP).",
                    "{src} envoie un morceau de son ou de vidéo à {dst}, en temps réel (RTP).",
                    "{src} envía un fragmento de sonido o vídeo a {dst} en tiempo real (RTP).",
                    "{src} sendet {dst} ein Stück Ton oder Bild in Echtzeit (RTP).",
                    "{src} отправляет {dst} фрагмент звука или видео в реальном времени (RTP)."
                ),
            ))
        }
        "sip" => sip(layer, ends, lang),
        "smb2" => smb(layer, ends, lang),
        "mqtt" => mqtt(layer, ends, lang),
        "snmp" => snmp(layer, ends, lang),
        "stp" => stp(layer, ends.0, lang),
        _ => None,
    }
}

/// ` "text".`, copied from the packet, or nothing.
fn quoted(layer: LayerView<'_>, name: &str, lang: Lang) -> String {
    text(layer, name).map(|text| format!(" {}.", quote(&text, lang))).unwrap_or_default()
}

fn stun(layer: LayerView<'_>, (src, dst): Ends<'_>, lang: Lang) -> Option<Texts> {
    let method = number(layer, "stun.type.method")?;
    if let Some(code) = number(layer, "stun.att.error") {
        return Some((
            say!(
                lang,
                "Refuses a request about addresses",
                "Refuse une demande d'adresse",
                "Rechaza una petición de dirección",
                "Lehnt eine Adressanfrage ab",
                "Отклоняет запрос об адресе"
            ),
            say!(
                lang,
                "{src} refuses a request from {dst} (STUN). Error code: {code}. 401 is normal: it asks to log in.",
                "{src} refuse une demande de {dst} (STUN). Code d'erreur\u{a0}: {code}. 401 est normal\u{a0}: il demande de s'identifier.",
                "{src} rechaza una petición de {dst} (STUN). Código de error: {code}. 401 es normal: pide identificarse.",
                "{src} lehnt eine Anfrage von {dst} ab (STUN). Fehlercode: {code}. 401 ist normal: Es verlangt eine Anmeldung.",
                "{src} отклоняет запрос {dst} (STUN). Код ошибки: {code}. 401 — это нормально: требуется вход."
            ),
        ));
    }
    match (method, number(layer, "stun.type.class")?) {
        (1, 2) => {
            let seen = address(layer, "stun.att.ipv4").or_else(|| address(layer, "stun.att.ipv6"));
            let detail = seen.map(|address| format!(" {address}.")).unwrap_or_default();
            Some((
                say!(
                    lang,
                    "Gives a public address",
                    "Donne une adresse publique",
                    "Da una dirección pública",
                    "Nennt eine öffentliche Adresse",
                    "Сообщает внешний адрес"
                ),
                say!(
                    lang,
                    "{src} tells {dst} which address it is seen with (STUN).{detail}",
                    "{src} indique à {dst} sous quelle adresse on le voit (STUN).{detail}",
                    "{src} indica a {dst} con qué dirección se le ve (STUN).{detail}",
                    "{src} teilt {dst} mit, unter welcher Adresse es sichtbar ist (STUN).{detail}",
                    "{src} сообщает {dst}, под каким адресом его видно (STUN).{detail}"
                ),
            ))
        }
        (1, 0 | 1) => Some((
            say!(
                lang,
                "Asks for its public address",
                "Demande son adresse publique",
                "Pregunta su dirección pública",
                "Fragt nach der eigenen öffentlichen Adresse",
                "Спрашивает свой внешний адрес"
            ),
            say!(
                lang,
                "{src} asks {dst} which address it is seen with, or checks that a direct path works (STUN). Calls and games do this.",
                "{src} demande à {dst} sous quelle adresse on le voit, ou vérifie qu'un chemin direct fonctionne (STUN). Les appels et les jeux font cela.",
                "{src} pregunta a {dst} con qué dirección se le ve, o comprueba que una ruta directa funciona (STUN). Lo hacen las llamadas y los juegos.",
                "{src} fragt {dst}, unter welcher Adresse es sichtbar ist, oder prüft einen direkten Weg (STUN). Das tun Anrufe und Spiele.",
                "{src} спрашивает у {dst}, под каким адресом его видно, или проверяет прямой путь (STUN). Так делают звонки и игры."
            ),
        )),
        (3 | 4 | 6..=9, _) => Some((
            say!(
                lang,
                "Prepares a relay for a call",
                "Prépare un relais pour un appel",
                "Prepara un relé para una llamada",
                "Bereitet eine Weiterleitung vor",
                "Готовит ретранслятор для звонка"
            ),
            say!(
                lang,
                "{src} and {dst} set up a relay, used when two machines cannot reach each other directly (TURN).",
                "{src} et {dst} préparent un relais, utilisé quand deux machines ne peuvent pas se joindre directement (TURN).",
                "{src} y {dst} preparan un relé, usado cuando dos equipos no pueden conectarse directamente (TURN).",
                "{src} und {dst} richten eine Weiterleitung ein, wenn zwei Geräte sich nicht direkt erreichen (TURN).",
                "{src} и {dst} настраивают ретранслятор: он нужен, когда два устройства не могут связаться напрямую (TURN)."
            ),
        )),
        _ => None,
    }
}

fn sip(layer: LayerView<'_>, (src, dst): Ends<'_>, lang: Lang) -> Option<Texts> {
    if let Some(method) = text(layer, "sip.method") {
        let detail = quoted(layer, "sip.to", lang);
        return match method.as_str() {
            "INVITE" => Some((
                say!(
                    lang,
                    "Starts a call",
                    "Lance un appel",
                    "Inicia una llamada",
                    "Beginnt einen Anruf",
                    "Начинает звонок"
                ),
                say!(
                    lang,
                    "{src} asks {dst} to start a call (SIP).{detail}",
                    "{src} demande à {dst} de lancer un appel (SIP).{detail}",
                    "{src} pide a {dst} iniciar una llamada (SIP).{detail}",
                    "{src} bittet {dst}, einen Anruf zu beginnen (SIP).{detail}",
                    "{src} просит {dst} начать звонок (SIP).{detail}"
                ),
            )),
            "BYE" | "CANCEL" => Some((
                say!(
                    lang,
                    "Ends a call",
                    "Termine un appel",
                    "Termina una llamada",
                    "Beendet einen Anruf",
                    "Завершает звонок"
                ),
                say!(
                    lang,
                    "{src} tells {dst} that the call is over (SIP).",
                    "{src} indique à {dst} que l'appel est terminé (SIP).",
                    "{src} indica a {dst} que la llamada ha terminado (SIP).",
                    "{src} teilt {dst} mit, dass der Anruf beendet ist (SIP).",
                    "{src} сообщает {dst}, что звонок завершён (SIP)."
                ),
            )),
            "REGISTER" => Some((
                say!(
                    lang,
                    "Says where to be called",
                    "Indique où être appelé",
                    "Indica dónde recibir llamadas",
                    "Meldet, wo es erreichbar ist",
                    "Сообщает, куда звонить"
                ),
                say!(
                    lang,
                    "{src} tells {dst} where its calls must arrive (SIP).{detail}",
                    "{src} indique à {dst} où ses appels doivent arriver (SIP).{detail}",
                    "{src} indica a {dst} dónde deben llegar sus llamadas (SIP).{detail}",
                    "{src} teilt {dst} mit, wo Anrufe ankommen sollen (SIP).{detail}",
                    "{src} сообщает {dst}, куда направлять звонки (SIP).{detail}"
                ),
            )),
            _ => Some((
                say!(
                    lang,
                    "Sends a message about a call",
                    "Envoie un message sur un appel",
                    "Envía un mensaje sobre una llamada",
                    "Sendet eine Nachricht zu einem Anruf",
                    "Отправляет сообщение о звонке"
                ),
                say!(
                    lang,
                    "{src} sends {dst} a request that goes with a call (SIP): {method}.",
                    "{src} envoie à {dst} une demande liée à un appel (SIP)\u{a0}: {method}.",
                    "{src} envía a {dst} una petición relacionada con una llamada (SIP): {method}.",
                    "{src} sendet {dst} eine Anfrage zu einem Anruf (SIP): {method}.",
                    "{src} отправляет {dst} запрос, связанный со звонком (SIP): {method}."
                ),
            )),
        };
    }
    let code = number(layer, "sip.status_code")?;
    let detail = quoted(layer, "sip.reason", lang);
    match code {
        0..200 => Some((
            say!(
                lang,
                "The call is in progress",
                "L'appel est en cours",
                "La llamada está en curso",
                "Der Anruf läuft",
                "Звонок выполняется"
            ),
            say!(
                lang,
                "{src} tells {dst} that the call is being set up or is ringing (SIP).{detail}",
                "{src} indique à {dst} que l'appel se prépare ou sonne (SIP).{detail}",
                "{src} indica a {dst} que la llamada se prepara o está sonando (SIP).{detail}",
                "{src} teilt {dst} mit, dass der Anruf aufgebaut wird oder klingelt (SIP).{detail}",
                "{src} сообщает {dst}, что вызов устанавливается или идёт звонок (SIP).{detail}"
            ),
        )),
        200..300 => Some((
            say!(
                lang,
                "Accepts what was asked",
                "Accepte ce qui est demandé",
                "Acepta lo pedido",
                "Nimmt die Anfrage an",
                "Принимает запрос"
            ),
            say!(
                lang,
                "{src} accepts what {dst} asked for the call (SIP).{detail}",
                "{src} accepte ce que {dst} a demandé pour l'appel (SIP).{detail}",
                "{src} acepta lo que {dst} pidió para la llamada (SIP).{detail}",
                "{src} nimmt an, was {dst} für den Anruf verlangt hat (SIP).{detail}",
                "{src} принимает то, что {dst} запросил для звонка (SIP).{detail}"
            ),
        )),
        _ => Some((
            say!(
                lang,
                "Does not accept what was asked",
                "N'accepte pas ce qui est demandé",
                "No acepta lo pedido",
                "Nimmt die Anfrage nicht an",
                "Не принимает запрос"
            ),
            say!(
                lang,
                "{src} does not do what {dst} asked (SIP).{detail} The line may be busy, or a password may be needed.",
                "{src} ne fait pas ce que {dst} a demandé (SIP).{detail} La ligne est peut-être occupée, ou un mot de passe est nécessaire.",
                "{src} no hace lo que {dst} pidió (SIP).{detail} Quizá la línea esté ocupada o haga falta una contraseña.",
                "{src} führt nicht aus, was {dst} verlangt hat (SIP).{detail} Vielleicht ist besetzt oder ein Passwort nötig.",
                "{src} не выполняет запрос {dst} (SIP).{detail} Возможно, линия занята или нужен пароль."
            ),
        )),
    }
}

fn smb(layer: LayerView<'_>, (src, dst): Ends<'_>, lang: Lang) -> Option<Texts> {
    match number(layer, "smb2.protocol_id")? {
        0xFD => {
            return Some((
                say!(
                    lang,
                    "Encrypted file sharing",
                    "Partage de fichiers chiffré",
                    "Uso compartido de archivos cifrado",
                    "Verschlüsselte Dateifreigabe",
                    "Зашифрованный обмен файлами"
                ),
                say!(
                    lang,
                    "{src} exchanges encrypted file sharing messages with {dst} (SMB).",
                    "{src} échange avec {dst} des messages chiffrés de partage de fichiers (SMB).",
                    "{src} intercambia con {dst} mensajes cifrados de archivos compartidos (SMB).",
                    "{src} tauscht mit {dst} verschlüsselte Nachrichten zur Dateifreigabe aus (SMB).",
                    "{src} обменивается с {dst} зашифрованными сообщениями об общих файлах (SMB)."
                ),
            ));
        }
        0xFF => {
            return Some((
                say!(
                    lang,
                    "Message in the old SMB 1 format",
                    "Message au format de l'ancien SMB 1",
                    "Mensaje en el formato antiguo SMB 1",
                    "Nachricht im alten Format SMB 1",
                    "Сообщение в старом формате SMB 1"
                ),
                say!(
                    lang,
                    "{src} sends {dst} a message of SMB 1, an old version of Windows file sharing. One such message at the start is normal: both sides are looking for a common version. If others follow, the old version is really used, and it is no longer considered safe.",
                    "{src} envoie à {dst} un message de SMB 1, une ancienne version du partage de fichiers Windows. Un seul message de ce type au début est normal\u{a0}: les deux machines cherchent une version commune. Si d'autres suivent, l'ancienne version est vraiment utilisée, et elle n'est plus considérée comme sûre.",
                    "{src} envía a {dst} un mensaje de SMB 1, una versión antigua del uso compartido de archivos de Windows. Un solo mensaje así al principio es normal: ambos buscan una versión común. Si siguen otros, se usa de verdad la versión antigua, que ya no se considera segura.",
                    "{src} sendet {dst} eine Nachricht von SMB 1, einer alten Version der Windows-Dateifreigabe. Eine einzelne am Anfang ist normal: Beide Seiten suchen eine gemeinsame Version. Folgen weitere, wird die alte Version wirklich genutzt, und sie gilt nicht mehr als sicher.",
                    "{src} отправляет {dst} сообщение SMB 1 — старой версии общего доступа Windows. Одно такое сообщение в начале — это нормально: стороны ищут общую версию. Если за ним идут другие, старая версия действительно используется, а она больше не считается безопасной."
                ),
            ));
        }
        _ => {}
    }
    // Chained messages: the first one says what is done.
    let message = field(layer, "smb2.message")?;
    let action = lang.pick(match number(message, "smb2.cmd")? {
        0 => [
            "agree on a version",
            "choisir une version",
            "acordar una versión",
            "Version vereinbaren",
            "согласовать версию",
        ],
        1 => ["log in", "ouvrir une session", "iniciar sesión", "anmelden", "войти в систему"],
        2 => ["log out", "fermer la session", "cerrar sesión", "abmelden", "выйти из системы"],
        3 => [
            "open a shared folder",
            "ouvrir un dossier partagé",
            "abrir una carpeta compartida",
            "Freigabe öffnen",
            "открыть общую папку",
        ],
        4 => [
            "leave a shared folder",
            "quitter un dossier partagé",
            "dejar una carpeta compartida",
            "Freigabe verlassen",
            "покинуть общую папку",
        ],
        5 => [
            "open a file or folder",
            "ouvrir un fichier ou un dossier",
            "abrir un archivo o carpeta",
            "Datei oder Ordner öffnen",
            "открыть файл или папку",
        ],
        6 => [
            "close a file",
            "fermer un fichier",
            "cerrar un archivo",
            "Datei schließen",
            "закрыть файл",
        ],
        8 => ["read a file", "lire un fichier", "leer un archivo", "Datei lesen", "прочитать файл"],
        9 => [
            "write to a file",
            "écrire dans un fichier",
            "escribir en un archivo",
            "in Datei schreiben",
            "записать в файл",
        ],
        14 => [
            "list a folder",
            "lister un dossier",
            "listar una carpeta",
            "Ordner auflisten",
            "показать содержимое папки",
        ],
        15 => [
            "watch a folder",
            "surveiller un dossier",
            "vigilar una carpeta",
            "Ordner überwachen",
            "следить за папкой",
        ],
        16 => [
            "read properties",
            "lire des propriétés",
            "leer propiedades",
            "Eigenschaften lesen",
            "прочитать свойства",
        ],
        17 => [
            "change properties",
            "modifier des propriétés",
            "cambiar propiedades",
            "Eigenschaften ändern",
            "изменить свойства",
        ],
        _ => [
            "other operation",
            "autre opération",
            "otra operación",
            "anderer Vorgang",
            "другая операция",
        ],
    });
    if number(message, "smb2.flags.response")? == 0 {
        return Some((
            say!(
                lang,
                "Shared files: {action}",
                "Fichiers partagés\u{a0}: {action}",
                "Archivos compartidos: {action}",
                "Dateifreigabe: {action}",
                "Общие файлы: {action}"
            ),
            say!(
                lang,
                "{src} sends a file sharing request to {dst} (SMB): {action}.",
                "{src} envoie une demande de partage de fichiers à {dst} (SMB)\u{a0}: {action}.",
                "{src} envía a {dst} una petición de archivos compartidos (SMB): {action}.",
                "{src} sendet {dst} eine Anfrage zur Dateifreigabe (SMB): {action}.",
                "{src} отправляет {dst} запрос к общим файлам (SMB): {action}."
            ),
        ));
    }
    match number(message, "smb2.nt_status")? {
        0 => Some((
            say!(
                lang,
                "Shared files: request accepted",
                "Fichiers partagés\u{a0}: demande acceptée",
                "Archivos compartidos: petición aceptada",
                "Dateifreigabe: Anfrage angenommen",
                "Общие файлы: запрос принят"
            ),
            say!(
                lang,
                "{src} did what {dst} asked (SMB): {action}.",
                "{src} a fait ce que {dst} demandait (SMB)\u{a0}: {action}.",
                "{src} hizo lo que {dst} pidió (SMB): {action}.",
                "{src} hat ausgeführt, was {dst} verlangte (SMB): {action}.",
                "{src} выполнил запрос {dst} (SMB): {action}."
            ),
        )),
        // Pending, more data than fits, end of a list, next step of the login.
        0x103 | 0x8000_0005 | 0x8000_0006 | 0xC000_0016 => Some((
            say!(
                lang,
                "Shared files: the exchange continues",
                "Fichiers partagés\u{a0}: l'échange continue",
                "Archivos compartidos: sigue el intercambio",
                "Dateifreigabe: Austausch geht weiter",
                "Общие файлы: обмен продолжается"
            ),
            say!(
                lang,
                "{src} tells {dst} that the request is not finished (SMB): {action}. This is a normal step.",
                "{src} indique à {dst} que la demande n'est pas terminée (SMB)\u{a0}: {action}. C'est une étape normale.",
                "{src} indica a {dst} que la petición no ha terminado (SMB): {action}. Es un paso normal.",
                "{src} teilt {dst} mit, dass die Anfrage noch läuft (SMB): {action}. Das ist ein normaler Schritt.",
                "{src} сообщает {dst}, что запрос ещё не завершён (SMB): {action}. Это обычный этап."
            ),
        )),
        status => Some((
            say!(
                lang,
                "Shared files: request refused",
                "Fichiers partagés\u{a0}: demande refusée",
                "Archivos compartidos: petición rechazada",
                "Dateifreigabe: Anfrage abgelehnt",
                "Общие файлы: запрос отклонён"
            ),
            say!(
                lang,
                "{src} did not do what {dst} asked (SMB): {action}. Result code: 0x{status:08x}.",
                "{src} n'a pas fait ce que {dst} demandait (SMB)\u{a0}: {action}. Code de résultat\u{a0}: 0x{status:08x}.",
                "{src} no hizo lo que {dst} pidió (SMB): {action}. Código de resultado: 0x{status:08x}.",
                "{src} hat nicht ausgeführt, was {dst} verlangte (SMB): {action}. Ergebniscode: 0x{status:08x}.",
                "{src} не выполнил запрос {dst} (SMB): {action}. Код результата: 0x{status:08x}."
            ),
        )),
    }
}

fn mqtt(layer: LayerView<'_>, (src, dst): Ends<'_>, lang: Lang) -> Option<Texts> {
    match number(layer, "mqtt.msgtype")? {
        1 => {
            let detail = quoted(layer, "mqtt.clientid", lang);
            let password = if number(layer, "mqtt.conflag.passwd") == Some(1) {
                say!(
                    lang,
                    " It also sends a password, which anyone on the path can read.",
                    " Il envoie aussi un mot de passe, lisible par n'importe qui sur le trajet.",
                    " También envía una contraseña, que cualquiera en el camino puede leer.",
                    " Dabei wird auch ein Passwort gesendet, das jeder auf dem Weg lesen kann.",
                    " Он отправляет и пароль, который может прочитать любой на пути."
                )
            } else {
                String::new()
            };
            Some((
                say!(
                    lang,
                    "Connects to the message server",
                    "Se connecte au serveur de messages",
                    "Se conecta al servidor de mensajes",
                    "Verbindet sich mit dem Nachrichtenserver",
                    "Подключается к серверу сообщений"
                ),
                say!(
                    lang,
                    "{src} connects to the message server {dst} (MQTT).{detail}{password}",
                    "{src} se connecte au serveur de messages {dst} (MQTT).{detail}{password}",
                    "{src} se conecta al servidor de mensajes {dst} (MQTT).{detail}{password}",
                    "{src} verbindet sich mit dem Nachrichtenserver {dst} (MQTT).{detail}{password}",
                    "{src} подключается к серверу сообщений {dst} (MQTT).{detail}{password}"
                ),
            ))
        }
        2 if number(layer, "mqtt.conack.val")? == 0 => Some((
            say!(
                lang,
                "Accepts the connection",
                "Accepte la connexion",
                "Acepta la conexión",
                "Nimmt die Verbindung an",
                "Принимает подключение"
            ),
            say!(
                lang,
                "{src} accepts the connection of {dst} (MQTT).",
                "{src} accepte la connexion de {dst} (MQTT).",
                "{src} acepta la conexión de {dst} (MQTT).",
                "{src} nimmt die Verbindung von {dst} an (MQTT).",
                "{src} принимает подключение {dst} (MQTT)."
            ),
        )),
        2 => Some((
            say!(
                lang,
                "Refuses the connection",
                "Refuse la connexion",
                "Rechaza la conexión",
                "Lehnt die Verbindung ab",
                "Отклоняет подключение"
            ),
            say!(
                lang,
                "{src} refuses the connection of {dst} (MQTT).",
                "{src} refuse la connexion de {dst} (MQTT).",
                "{src} rechaza la conexión de {dst} (MQTT).",
                "{src} lehnt die Verbindung von {dst} ab (MQTT).",
                "{src} отклоняет подключение {dst} (MQTT)."
            ),
        )),
        3 => {
            let detail = quoted(layer, "mqtt.topic", lang);
            // MQTT 5 may replace the topic by a number.
            let detail = if detail.is_empty() { " ?.".to_owned() } else { detail };
            Some((
                say!(
                    lang,
                    "Publishes a value",
                    "Publie une valeur",
                    "Publica un valor",
                    "Veröffentlicht einen Wert",
                    "Публикует значение"
                ),
                say!(
                    lang,
                    "{src} sends {dst} a new value (MQTT). Topic:{detail}",
                    "{src} envoie à {dst} une nouvelle valeur (MQTT). Sujet\u{a0}:{detail}",
                    "{src} envía a {dst} un valor nuevo (MQTT). Tema:{detail}",
                    "{src} sendet {dst} einen neuen Wert (MQTT). Thema:{detail}",
                    "{src} отправляет {dst} новое значение (MQTT). Тема:{detail}"
                ),
            ))
        }
        8 => {
            let detail = quoted(layer, "mqtt.topic", lang);
            Some((
                say!(
                    lang,
                    "Subscribes to a topic",
                    "S'abonne à un sujet",
                    "Se suscribe a un tema",
                    "Abonniert ein Thema",
                    "Подписывается на тему"
                ),
                say!(
                    lang,
                    "{src} asks {dst} to send it the new values of a topic (MQTT).{detail}",
                    "{src} demande à {dst} de lui envoyer les nouvelles valeurs d'un sujet (MQTT).{detail}",
                    "{src} pide a {dst} que le envíe los valores nuevos de un tema (MQTT).{detail}",
                    "{src} bittet {dst} um die neuen Werte eines Themas (MQTT).{detail}",
                    "{src} просит {dst} присылать новые значения темы (MQTT).{detail}"
                ),
            ))
        }
        12 | 13 => Some((
            say!(
                lang,
                "Checks that the connection is alive",
                "Vérifie que la connexion est active",
                "Comprueba que la conexión sigue viva",
                "Prüft, ob die Verbindung noch besteht",
                "Проверяет, что связь жива"
            ),
            say!(
                lang,
                "{src} and {dst} check that their connection still works (MQTT).",
                "{src} et {dst} vérifient que leur connexion fonctionne toujours (MQTT).",
                "{src} y {dst} comprueban que su conexión sigue funcionando (MQTT).",
                "{src} und {dst} prüfen, ob ihre Verbindung noch funktioniert (MQTT).",
                "{src} и {dst} проверяют, что их соединение ещё работает (MQTT)."
            ),
        )),
        14 => Some((
            say!(
                lang,
                "Ends the connection",
                "Termine la connexion",
                "Termina la conexión",
                "Beendet die Verbindung",
                "Завершает соединение"
            ),
            say!(
                lang,
                "{src} tells {dst} that it disconnects (MQTT).",
                "{src} indique à {dst} qu'il se déconnecte (MQTT).",
                "{src} indica a {dst} que se desconecta (MQTT).",
                "{src} teilt {dst} mit, dass die Verbindung getrennt wird (MQTT).",
                "{src} сообщает {dst}, что отключается (MQTT)."
            ),
        )),
        4..=7 | 9 | 11 => Some((
            say!(
                lang,
                "Confirms a message",
                "Confirme un message",
                "Confirma un mensaje",
                "Bestätigt eine Nachricht",
                "Подтверждает сообщение"
            ),
            say!(
                lang,
                "{src} confirms to {dst} that a message was handled (MQTT).",
                "{src} confirme à {dst} qu'un message a été traité (MQTT).",
                "{src} confirma a {dst} que un mensaje fue tratado (MQTT).",
                "{src} bestätigt {dst}, dass eine Nachricht verarbeitet wurde (MQTT).",
                "{src} подтверждает {dst}, что сообщение обработано (MQTT)."
            ),
        )),
        _ => None,
    }
}

fn snmp(layer: LayerView<'_>, (src, dst): Ends<'_>, lang: Lang) -> Option<Texts> {
    if number(layer, "snmp.version")? == 3 {
        return Some((
            say!(
                lang,
                "Protected monitoring message",
                "Message de surveillance protégé",
                "Mensaje de supervisión protegido",
                "Geschützte Überwachungsnachricht",
                "Защищённое сообщение мониторинга"
            ),
            say!(
                lang,
                "{src} exchanges a monitoring message with {dst} (SNMP version 3). octetry does not decode this version.",
                "{src} échange un message de surveillance avec {dst} (SNMP version 3). octetry ne décode pas cette version.",
                "{src} intercambia un mensaje de supervisión con {dst} (SNMP versión 3). octetry no decodifica esta versión.",
                "{src} tauscht mit {dst} eine Überwachungsnachricht aus (SNMP Version 3). octetry dekodiert diese Version nicht.",
                "{src} обменивается с {dst} сообщением мониторинга (SNMP версии 3). octetry эту версию не разбирает."
            ),
        ));
    }
    let clear = say!(
        lang,
        " The access word is not encrypted.",
        " Le mot d'accès n'est pas chiffré.",
        " La palabra de acceso no va cifrada.",
        " Das Zugangswort ist nicht verschlüsselt.",
        " Слово доступа не зашифровано."
    );
    match number(layer, "snmp.pdu")? {
        0xA0 | 0xA1 | 0xA5 => Some((
            say!(
                lang,
                "Reads values of a device",
                "Lit des valeurs d'un équipement",
                "Lee valores de un equipo",
                "Liest Werte eines Geräts",
                "Читает показатели устройства"
            ),
            say!(
                lang,
                "{src} asks {dst} for measurements or settings (SNMP).{clear}",
                "{src} demande à {dst} des mesures ou des réglages (SNMP).{clear}",
                "{src} pide a {dst} medidas o ajustes (SNMP).{clear}",
                "{src} fragt {dst} nach Messwerten oder Einstellungen (SNMP).{clear}",
                "{src} запрашивает у {dst} показатели или настройки (SNMP).{clear}"
            ),
        )),
        0xA2 => Some((
            say!(
                lang,
                "Gives the values asked",
                "Donne les valeurs demandées",
                "Da los valores pedidos",
                "Nennt die gewünschten Werte",
                "Сообщает запрошенные значения"
            ),
            say!(
                lang,
                "{src} answers the request of {dst} (SNMP).{clear}",
                "{src} répond à la demande de {dst} (SNMP).{clear}",
                "{src} responde a la petición de {dst} (SNMP).{clear}",
                "{src} beantwortet die Anfrage von {dst} (SNMP).{clear}",
                "{src} отвечает на запрос {dst} (SNMP).{clear}"
            ),
        )),
        0xA3 => Some((
            say!(
                lang,
                "Changes a setting of a device",
                "Modifie un réglage d'un équipement",
                "Cambia un ajuste de un equipo",
                "Ändert eine Einstellung eines Geräts",
                "Меняет настройку устройства"
            ),
            say!(
                lang,
                "{src} asks {dst} to change a setting (SNMP).{clear}",
                "{src} demande à {dst} de modifier un réglage (SNMP).{clear}",
                "{src} pide a {dst} que cambie un ajuste (SNMP).{clear}",
                "{src} bittet {dst}, eine Einstellung zu ändern (SNMP).{clear}",
                "{src} просит {dst} изменить настройку (SNMP).{clear}"
            ),
        )),
        0xA4 | 0xA6 | 0xA7 => Some((
            say!(
                lang,
                "Reports an event",
                "Signale un événement",
                "Avisa de un evento",
                "Meldet ein Ereignis",
                "Сообщает о событии"
            ),
            say!(
                lang,
                "{src} reports an event to {dst}, which monitors it (SNMP).{clear}",
                "{src} signale un événement à {dst}, qui le surveille (SNMP).{clear}",
                "{src} avisa de un evento a {dst}, que lo supervisa (SNMP).{clear}",
                "{src} meldet {dst}, der Überwachung, ein Ereignis (SNMP).{clear}",
                "{src} сообщает о событии {dst}, который за ним следит (SNMP).{clear}"
            ),
        )),
        _ => None,
    }
}

fn stp(layer: LayerView<'_>, src: &str, lang: Lang) -> Option<Texts> {
    if number(layer, "stp.type")? == 0x80 || number(layer, "stp.flags.tc") == Some(1) {
        return Some((
            say!(
                lang,
                "Reports a change in the network",
                "Signale un changement du réseau",
                "Avisa de un cambio en la red",
                "Meldet eine Änderung im Netz",
                "Сообщает об изменении сети"
            ),
            say!(
                lang,
                "The switch {src} says that a link has just appeared or disappeared (STP). If it happens often, a cable or a device may be unstable.",
                "Le switch {src} signale qu'une liaison vient d'apparaître ou de disparaître (STP). Si cela se répète souvent, un câble ou un appareil est peut-être instable.",
                "El switch {src} avisa de que un enlace acaba de aparecer o desaparecer (STP). Si ocurre a menudo, un cable o un equipo puede ser inestable.",
                "Der Switch {src} meldet, dass eine Verbindung neu ist oder gerade wegfiel (STP). Passiert das oft, ist vielleicht ein Kabel oder Gerät instabil.",
                "Коммутатор {src} сообщает, что связь только что появилась или исчезла (STP). Если это повторяется часто, возможно, неисправен кабель или устройство."
            ),
        ));
    }
    let root = address(layer, "stp.root.hw")?;
    if number(layer, "stp.root.cost")? == 0 {
        return Some((
            say!(
                lang,
                "Is the central switch of the network",
                "Est le switch central du réseau",
                "Es el switch central de la red",
                "Ist der zentrale Switch des Netzes",
                "Это центральный коммутатор сети"
            ),
            say!(
                lang,
                "The switch {src} reminds the others that it is the center of the network (STP). It repeats this message regularly.",
                "Le switch {src} rappelle aux autres qu'il est le centre du réseau (STP). Il répète ce message régulièrement.",
                "El switch {src} recuerda a los demás que es el centro de la red (STP). Repite este mensaje con regularidad.",
                "Der Switch {src} erinnert die anderen daran, dass er die Mitte des Netzes ist (STP). Er wiederholt das regelmäßig.",
                "Коммутатор {src} напоминает остальным, что он — центр сети (STP). Это сообщение он регулярно повторяет."
            ),
        ));
    }
    Some((
        say!(
            lang,
            "Names the central switch",
            "Indique le switch central",
            "Indica el switch central",
            "Nennt den zentralen Switch",
            "Называет центральный коммутатор"
        ),
        say!(
            lang,
            "The switch {src} says that the center of the network is {root} (STP). Switches use this to avoid loops.",
            "Le switch {src} indique que le centre du réseau est {root} (STP). Les switchs s'en servent pour éviter les boucles.",
            "El switch {src} indica que el centro de la red es {root} (STP). Los switches lo usan para evitar bucles.",
            "Der Switch {src} nennt {root} als Mitte des Netzes (STP). So vermeiden Switches Schleifen.",
            "Коммутатор {src} сообщает, что центр сети — {root} (STP). Так коммутаторы избегают петель."
        ),
    ))
}
