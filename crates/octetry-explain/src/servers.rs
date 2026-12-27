//! What servers and their clients say: files, mail and remote control.

use crate::local::{Ends, Texts};
use crate::lookup::{Scope, cut, field, number, quote, text};
use crate::{Lang, say};
use octetry_core::LayerView;

/// Longest command shown in a headline.
const MAX_COMMAND: usize = 20;

pub(crate) fn describe(
    name: &str,
    layer: LayerView<'_>,
    ends: Ends<'_>,
    lang: Lang,
) -> Option<Texts> {
    match name {
        "ssh" => ssh(layer, ends, lang),
        "ftp" => conversation(layer, ("FTP", FTP), ends, lang),
        "smtp" => conversation(layer, ("SMTP", SMTP), ends, lang),
        "pop" => conversation(layer, ("POP3", POP), ends, lang),
        "imap" => conversation(layer, ("IMAP", IMAP), ends, lang),
        _ => None,
    }
}

/// Line, command, argument, status and text.
type Fields = [&'static str; 5];
const FTP: Fields = [
    "ftp.line",
    "ftp.request.command",
    "ftp.request.arg",
    "ftp.response.status",
    "ftp.response.text",
];
const SMTP: Fields = [
    "smtp.line",
    "smtp.request.command",
    "smtp.request.arg",
    "smtp.response.status",
    "smtp.response.text",
];
const POP: Fields = [
    "pop.line",
    "pop.request.command",
    "pop.request.arg",
    "pop.response.status",
    "pop.response.text",
];
const IMAP: Fields = [
    "imap.line",
    "imap.request.command",
    "imap.request.arg",
    "imap.response.status",
    "imap.response.text",
];

/// ` "text".`, copied from the packet.
fn detail<'a>(scope: impl Scope<'a>, field: &str, lang: Lang) -> String {
    text(scope, field).map(|text| format!(" {}.", quote(&text, lang))).unwrap_or_default()
}

fn conversation(
    layer: LayerView<'_>,
    (protocol, [line, command, argument, status, reply]): (&str, Fields),
    (src, dst): Ends<'_>,
    lang: Lang,
) -> Option<Texts> {
    // The next lines may be about something else.
    let line = field(layer, line)?;
    if let Some(command) = text(line, command) {
        let command = cut(&command.to_uppercase(), MAX_COMMAND);
        let details = text(line, argument).unwrap_or_default().to_uppercase();
        let detail = detail(line, argument, lang);
        // AUTH PLAIN may carry the password at once.
        let has_password = details.strip_prefix("PLAIN ").is_some_and(|value| !value.is_empty());
        return Some(match (protocol, command.as_str()) {
            ("FTP" | "POP3", "PASS") | ("IMAP", "LOGIN") => (
                say!(
                    lang,
                    "Sends a password in clear text",
                    "Envoie un mot de passe en clair",
                    "Envía una contraseña sin cifrar",
                    "Sendet ein Passwort im Klartext",
                    "Отправляет пароль открытым текстом"
                ),
                say!(
                    lang,
                    "{src} sends a password to {dst} without encryption ({protocol}). Anyone on the path can read it.",
                    "{src} envoie un mot de passe à {dst} sans chiffrement ({protocol}). N'importe qui sur le trajet peut le lire.",
                    "{src} envía una contraseña a {dst} sin cifrar ({protocol}). Cualquiera en el camino puede leerla.",
                    "{src} sendet {dst} ein Passwort ohne Verschlüsselung ({protocol}). Jeder auf dem Weg kann es lesen.",
                    "{src} отправляет {dst} пароль без шифрования ({protocol}). Его может прочитать любой на пути."
                ),
            ),
            ("SMTP" | "POP3", "AUTH") if has_password => (
                say!(
                    lang,
                    "Sends a password in clear text",
                    "Envoie un mot de passe en clair",
                    "Envía una contraseña sin cifrar",
                    "Sendet ein Passwort im Klartext",
                    "Отправляет пароль открытым текстом"
                ),
                say!(
                    lang,
                    "{src} sends a password to {dst} without encryption ({protocol}). Anyone on the path can read it.",
                    "{src} envoie un mot de passe à {dst} sans chiffrement ({protocol}). N'importe qui sur le trajet peut le lire.",
                    "{src} envía una contraseña a {dst} sin cifrar ({protocol}). Cualquiera en el camino puede leerla.",
                    "{src} sendet {dst} ein Passwort ohne Verschlüsselung ({protocol}). Jeder auf dem Weg kann es lesen.",
                    "{src} отправляет {dst} пароль без шифрования ({protocol}). Его может прочитать любой на пути."
                ),
            ),
            (_, "STARTTLS" | "STLS") => (
                say!(
                    lang,
                    "Asks to switch to encryption",
                    "Demande à passer en mode chiffré",
                    "Pide pasar a una conexión cifrada",
                    "Will zur Verschlüsselung wechseln",
                    "Просит перейти на шифрование"
                ),
                say!(
                    lang,
                    "{src} asks {dst} to encrypt the rest of the conversation ({protocol}).",
                    "{src} demande à {dst} de chiffrer la suite de la conversation ({protocol}).",
                    "{src} pide a {dst} cifrar el resto de la conversación ({protocol}).",
                    "{src} bittet {dst}, den Rest des Gesprächs zu verschlüsseln ({protocol}).",
                    "{src} просит {dst} зашифровать остальную часть диалога ({protocol})."
                ),
            ),
            ("FTP", "AUTH") => (
                say!(
                    lang,
                    "Asks to switch to encryption",
                    "Demande à passer en mode chiffré",
                    "Pide pasar a una conexión cifrada",
                    "Will zur Verschlüsselung wechseln",
                    "Просит перейти на шифрование"
                ),
                say!(
                    lang,
                    "{src} asks {dst} to encrypt the rest of the conversation ({protocol}).",
                    "{src} demande à {dst} de chiffrer la suite de la conversation ({protocol}).",
                    "{src} pide a {dst} cifrar el resto de la conversación ({protocol}).",
                    "{src} bittet {dst}, den Rest des Gesprächs zu verschlüsseln ({protocol}).",
                    "{src} просит {dst} зашифровать остальную часть диалога ({protocol})."
                ),
            ),
            (_, "USER") => (
                say!(
                    lang,
                    "Gives its user name",
                    "Donne son nom d'utilisateur",
                    "Da su nombre de usuario",
                    "Nennt den Benutzernamen",
                    "Сообщает имя пользователя"
                ),
                say!(
                    lang,
                    "{src} gives its user name to {dst} to log in ({protocol}).{detail}",
                    "{src} donne son nom d'utilisateur à {dst} pour se connecter ({protocol}).{detail}",
                    "{src} da su nombre de usuario a {dst} para iniciar sesión ({protocol}).{detail}",
                    "{src} nennt {dst} den Benutzernamen, um sich anzumelden ({protocol}).{detail}",
                    "{src} сообщает {dst} имя пользователя для входа ({protocol}).{detail}"
                ),
            ),
            ("FTP", "RETR") => (
                say!(
                    lang,
                    "Downloads a file",
                    "Télécharge un fichier",
                    "Descarga un archivo",
                    "Lädt eine Datei herunter",
                    "Скачивает файл"
                ),
                say!(
                    lang,
                    "{src} asks {dst} for a file ({protocol}).{detail}",
                    "{src} demande un fichier à {dst} ({protocol}).{detail}",
                    "{src} pide un archivo a {dst} ({protocol}).{detail}",
                    "{src} fordert von {dst} eine Datei an ({protocol}).{detail}",
                    "{src} запрашивает файл у {dst} ({protocol}).{detail}"
                ),
            ),
            ("FTP", "STOR" | "STOU" | "APPE") => (
                say!(
                    lang,
                    "Sends a file",
                    "Envoie un fichier",
                    "Envía un archivo",
                    "Sendet eine Datei",
                    "Отправляет файл"
                ),
                say!(
                    lang,
                    "{src} is about to send a file to {dst} ({protocol}).{detail}",
                    "{src} s'apprête à envoyer un fichier à {dst} ({protocol}).{detail}",
                    "{src} va a enviar un archivo a {dst} ({protocol}).{detail}",
                    "{src} will {dst} eine Datei senden ({protocol}).{detail}",
                    "{src} собирается отправить файл {dst} ({protocol}).{detail}"
                ),
            ),
            ("SMTP", "MAIL") => (
                say!(
                    lang,
                    "Gives the sender of a mail",
                    "Donne l'expéditeur d'un e-mail",
                    "Da el remitente de un correo",
                    "Nennt den Absender einer E-Mail",
                    "Называет отправителя письма"
                ),
                say!(
                    lang,
                    "{src} starts to send a mail through {dst} and names its sender ({protocol}).{detail}",
                    "{src} commence à envoyer un e-mail par {dst} et indique son expéditeur ({protocol}).{detail}",
                    "{src} empieza a enviar un correo por {dst} e indica su remitente ({protocol}).{detail}",
                    "{src} beginnt, über {dst} eine E-Mail zu senden, und nennt den Absender ({protocol}).{detail}",
                    "{src} начинает отправку письма через {dst} и называет отправителя ({protocol}).{detail}"
                ),
            ),
            ("SMTP", "RCPT") => (
                say!(
                    lang,
                    "Gives a recipient of a mail",
                    "Donne un destinataire d'un e-mail",
                    "Da un destinatario de un correo",
                    "Nennt einen Empfänger einer E-Mail",
                    "Называет получателя письма"
                ),
                say!(
                    lang,
                    "{src} tells {dst} who the mail is for ({protocol}).{detail}",
                    "{src} indique à {dst} à qui l'e-mail est destiné ({protocol}).{detail}",
                    "{src} indica a {dst} para quién es el correo ({protocol}).{detail}",
                    "{src} teilt {dst} mit, für wen die E-Mail ist ({protocol}).{detail}",
                    "{src} сообщает {dst}, кому предназначено письмо ({protocol}).{detail}"
                ),
            ),
            (_, "RETR" | "FETCH") => (
                say!(
                    lang,
                    "Asks for a mail",
                    "Demande un e-mail",
                    "Pide un correo",
                    "Fordert eine E-Mail an",
                    "Запрашивает письмо"
                ),
                say!(
                    lang,
                    "{src} asks {dst} for the content of one or more mails ({protocol}).",
                    "{src} demande à {dst} le contenu d'un ou de plusieurs e-mails ({protocol}).",
                    "{src} pide a {dst} el contenido de uno o varios correos ({protocol}).",
                    "{src} fordert von {dst} den Inhalt einer oder mehrerer E-Mails an ({protocol}).",
                    "{src} запрашивает у {dst} содержимое одного или нескольких писем ({protocol})."
                ),
            ),
            (_, "QUIT" | "LOGOUT") => (
                say!(
                    lang,
                    "Ends the conversation",
                    "Termine la conversation",
                    "Termina la conversación",
                    "Beendet das Gespräch",
                    "Завершает диалог"
                ),
                say!(
                    lang,
                    "{src} tells {dst} that it has finished ({protocol}).",
                    "{src} indique à {dst} qu'il a terminé ({protocol}).",
                    "{src} indica a {dst} que ha terminado ({protocol}).",
                    "{src} teilt {dst} mit, dass alles erledigt ist ({protocol}).",
                    "{src} сообщает {dst}, что закончил ({protocol})."
                ),
            ),
            _ => (
                say!(
                    lang,
                    "Sends the command {command}",
                    "Envoie la commande {command}",
                    "Envía la orden {command}",
                    "Sendet den Befehl {command}",
                    "Отправляет команду {command}"
                ),
                say!(
                    lang,
                    "{src} sends the command {command} to {dst} ({protocol}).",
                    "{src} envoie la commande {command} à {dst} ({protocol}).",
                    "{src} envía la orden {command} a {dst} ({protocol}).",
                    "{src} sendet {dst} den Befehl {command} ({protocol}).",
                    "{src} отправляет {dst} команду {command} ({protocol})."
                ),
            ),
        });
    }
    let detail = detail(line, reply, lang);
    let refused = match number(line, status) {
        Some(code) => code >= 400,
        None => match text(line, status) {
            Some(status) => matches!(status.to_uppercase().as_str(), "-ERR" | "NO" | "BAD"),
            // Only IMAP sends lines without a result. An unfinished line says nothing.
            None => {
                text(line, reply)?;
                return Some((
                    say!(
                        lang,
                        "Sends information",
                        "Envoie des informations",
                        "Envía información",
                        "Sendet Informationen",
                        "Отправляет сведения"
                    ),
                    say!(
                        lang,
                        "{src} sends {dst} information about the mailbox ({protocol}).{detail}",
                        "{src} envoie à {dst} des informations sur la boîte aux lettres ({protocol}).{detail}",
                        "{src} envía a {dst} información sobre el buzón ({protocol}).{detail}",
                        "{src} sendet {dst} Informationen über das Postfach ({protocol}).{detail}",
                        "{src} отправляет {dst} сведения о почтовом ящике ({protocol}).{detail}"
                    ),
                ));
            }
        },
    };
    Some(if refused {
        (
            say!(
                lang,
                "Refuses or reports a problem",
                "Refuse ou signale un problème",
                "Rechaza o avisa de un problema",
                "Lehnt ab oder meldet ein Problem",
                "Отказывает или сообщает об ошибке"
            ),
            say!(
                lang,
                "{src} tells {dst} that it cannot do what was asked ({protocol}).{detail}",
                "{src} indique à {dst} qu'il ne peut pas faire ce qui est demandé ({protocol}).{detail}",
                "{src} indica a {dst} que no puede hacer lo pedido ({protocol}).{detail}",
                "{src} teilt {dst} mit, dass der Wunsch nicht erfüllt werden kann ({protocol}).{detail}",
                "{src} сообщает {dst}, что не может выполнить просьбу ({protocol}).{detail}"
            ),
        )
    } else {
        (
            say!(
                lang,
                "Accepts and continues",
                "Accepte et continue",
                "Acepta y continúa",
                "Stimmt zu und fährt fort",
                "Соглашается и продолжает"
            ),
            say!(
                lang,
                "{src} answers {dst} that all is well ({protocol}).{detail}",
                "{src} répond à {dst} que tout va bien ({protocol}).{detail}",
                "{src} responde a {dst} que todo va bien ({protocol}).{detail}",
                "{src} antwortet {dst}, dass alles in Ordnung ist ({protocol}).{detail}",
                "{src} отвечает {dst}, что всё в порядке ({protocol}).{detail}"
            ),
        )
    })
}

fn ssh(layer: LayerView<'_>, (src, dst): Ends<'_>, lang: Lang) -> Option<Texts> {
    match number(layer, "ssh.message_code") {
        Some(20) => Some((
            say!(
                lang,
                "Lists the encryption it accepts",
                "Liste les chiffrements qu'il accepte",
                "Enumera los cifrados que acepta",
                "Nennt akzeptierte Verschlüsselungen",
                "Перечисляет допустимые шифры"
            ),
            say!(
                lang,
                "{src} tells {dst} which encryption methods it accepts, to choose one together (SSH).",
                "{src} indique à {dst} les méthodes de chiffrement qu'il accepte, pour en choisir une ensemble (SSH).",
                "{src} indica a {dst} qué métodos de cifrado acepta, para elegir uno juntos (SSH).",
                "{src} teilt {dst} die akzeptierten Verschlüsselungen mit, um gemeinsam eine zu wählen (SSH).",
                "{src} сообщает {dst} допустимые способы шифрования, чтобы вместе выбрать один (SSH)."
            ),
        )),
        Some(21 | 30..=49) => Some((
            say!(
                lang,
                "Agrees on the encryption keys",
                "Convient des clés de chiffrement",
                "Acuerda las claves de cifrado",
                "Vereinbart die Schlüssel",
                "Согласует ключи шифрования"
            ),
            say!(
                lang,
                "{src} and {dst} agree on secret keys. The rest of the connection will be encrypted (SSH).",
                "{src} et {dst} conviennent de clés secrètes. La suite de la connexion sera chiffrée (SSH).",
                "{src} y {dst} acuerdan claves secretas. El resto de la conexión irá cifrado (SSH).",
                "{src} und {dst} einigen sich auf geheime Schlüssel. Der Rest der Verbindung wird verschlüsselt (SSH).",
                "{src} и {dst} согласуют секретные ключи. Дальше соединение будет зашифровано (SSH)."
            ),
        )),
        _ => {
            text(layer, "ssh.protocol")?;
            let detail = detail(layer, "ssh.protocol", lang);
            Some((
                say!(
                    lang,
                    "Introduces its SSH program",
                    "Présente son programme SSH",
                    "Presenta su programa SSH",
                    "Stellt das eigene SSH-Programm vor",
                    "Представляет свою программу SSH"
                ),
                say!(
                    lang,
                    "{src} tells {dst} which version of SSH it uses, before anything else.{detail}",
                    "{src} indique à {dst} quelle version de SSH il utilise, avant toute chose.{detail}",
                    "{src} indica a {dst} qué versión de SSH usa, antes que nada.{detail}",
                    "{src} teilt {dst} zuerst mit, welche SSH-Version verwendet wird.{detail}",
                    "{src} первым делом сообщает {dst}, какую версию SSH использует.{detail}"
                ),
            ))
        }
    }
}
