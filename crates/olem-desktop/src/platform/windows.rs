use ::windows::ApplicationModel::Package;
use ::windows::Data::Xml::Dom::XmlDocument;
use ::windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
use ::windows::core::HSTRING;

pub fn notify(message: &str) {
    // Use this MSIX package's identity. Unpackaged builds keep the in-app alert.
    let _ = toast(message);
}

fn toast(message: &str) -> ::windows::core::Result<()> {
    let notifier = ToastNotificationManager::CreateToastNotifier()?;
    let text = message
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let doc = XmlDocument::new()?;
    doc.LoadXml(&HSTRING::from(format!(
        "<toast><visual><binding template=\"ToastGeneric\"><text>Olem</text><text>{text}</text></binding></visual></toast>"
    )))?;
    let toast = ToastNotification::CreateToastNotification(&doc)?;
    toast.SetTag(&HSTRING::from("olem-maintain"))?;
    notifier.Show(&toast)
}

/// App Installer owns both the update schedule and signature verification.
pub struct Updater(bool);

impl Updater {
    pub fn new() -> Self {
        Self(
            Package::Current()
                .and_then(|p| p.GetAppInstallerInfo())
                .and_then(|info| info.Uri())
                .is_ok(),
        )
    }

    pub fn description(&self) -> &'static str {
        if self.0 {
            "由 Windows App Installer 在启动时和后台自动更新"
        } else {
            "请通过 .appinstaller 安装以启用桌面自动更新"
        }
    }

    pub fn can_check(&self) -> bool {
        false
    }

    pub fn check(&self) {}
}
