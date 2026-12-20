use block2::RcBlock;
use objc2::msg_send;
use objc2::rc::{Allocated, Retained};
use objc2::runtime::{AnyClass, AnyObject, Bool};
use objc2_foundation::{NSBundle, NSError, NSString, ns_string};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotificationRequest,
    UNUserNotificationCenter,
};

pub fn notify(message: &str) {
    // UNUserNotificationCenter raises an exception for an unbundled cargo run.
    if NSBundle::mainBundle().bundleIdentifier().is_none() {
        return;
    }
    let text = message.to_owned();
    let handler = RcBlock::new(move |allowed: Bool, _: *mut NSError| {
        if allowed.as_bool() {
            let content = UNMutableNotificationContent::new();
            content.setTitle(ns_string!("Olem"));
            content.setBody(&NSString::from_str(&text));
            let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
                ns_string!("olem-maintenance"),
                &content,
                None,
            );
            UNUserNotificationCenter::currentNotificationCenter()
                .addNotificationRequest_withCompletionHandler(&request, None);
        }
    });
    UNUserNotificationCenter::currentNotificationCenter()
        .requestAuthorizationWithOptions_completionHandler(UNAuthorizationOptions::Alert, &handler);
}

/// Retain Sparkle's standard controller for the lifetime of the main event loop.
/// The development build has no feed and never searches system framework paths.
pub struct Updater(Option<Retained<AnyObject>>);

impl Updater {
    pub fn new() -> Self {
        Self(Self::load())
    }

    fn load() -> Option<Retained<AnyObject>> {
        let app = NSBundle::mainBundle();
        let feed = app.objectForInfoDictionaryKey(ns_string!("SUFeedURL"))?;
        let key = app.objectForInfoDictionaryKey(ns_string!("SUPublicEDKey"))?;
        if !feed
            .downcast_ref::<NSString>()?
            .to_string()
            .starts_with("https://")
            || key.downcast_ref::<NSString>()?.is_empty()
        {
            return None;
        }
        let path = format!("{}/Sparkle.framework", app.privateFrameworksPath()?);
        let framework = NSBundle::bundleWithPath(&NSString::from_str(&path))?;
        // SAFETY: this is the pinned Sparkle 2 framework inside the signed app.
        // Called on the main thread. Both nullable delegate arguments are nil.
        unsafe {
            framework.loadAndReturnError().ok()?;
            let class = AnyClass::get(c"SPUStandardUpdaterController")?;
            let controller: Allocated<AnyObject> = msg_send![class, alloc];
            msg_send![controller, initWithUpdaterDelegate: Option::<&AnyObject>::None,
                userDriverDelegate: Option::<&AnyObject>::None]
        }
    }

    pub fn description(&self) -> &'static str {
        if self.0.is_some() {
            "由 Sparkle 自动检查并验证签名更新"
        } else {
            "当前安装未启用桌面自动更新"
        }
    }

    pub fn can_check(&self) -> bool {
        self.0.is_some()
    }

    pub fn check(&self) {
        if let Some(controller) = self.0.as_ref() {
            // SAFETY: the retained SPUStandardUpdaterController is on its main thread.
            unsafe {
                let _: () = msg_send![&**controller, checkForUpdates: Option::<&AnyObject>::None];
            }
        }
    }
}
