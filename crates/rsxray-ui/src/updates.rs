use super::{App, Message, i18n, icons};
use chrono::{Local, Utc};
use iced::widget::{
    Space, button, checkbox, column, container, row, rule, scrollable, text, tooltip,
};
use iced::{Alignment, Background, Border, Color, Element, Length, Task};
use rsxray_core::{
    app_update::{self, Cache, CheckError, CheckResult},
    storage::Storage,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const BLUE: Color = Color::from_rgb(0.32, 0.65, 1.0);
const MUTED: Color = Color::from_rgb(0.69, 0.73, 0.8);

#[derive(Clone, Debug)]
pub(super) enum Action {
    Toggle,
    SetAutomatic(bool),
    Automatic,
    Manual,
    Refresh,
    Checked(CheckResult),
    Open,
    Copy,
}

pub(super) struct Panel {
    pub visible: bool,
    cache: Cache,
    pub checking: bool,
    open_failed: bool,
}

impl Panel {
    pub fn new(storage: &Storage) -> Self {
        Self {
            visible: false,
            cache: Cache::load(storage, VERSION),
            checking: false,
            open_failed: false,
        }
    }

    pub fn waiting_for_limit(&self) -> bool {
        self.visible && !self.cache.allowed(true, Utc::now())
    }
}

impl App {
    pub(super) fn handle_update_action(&mut self, action: Action) -> Task<Message> {
        let panel = &mut self.updates;
        match action {
            Action::Toggle => panel.visible = !panel.visible,
            Action::Refresh => (),
            Action::SetAutomatic(enabled) => {
                self.data.settings.auto_check_app_updates = enabled;
                self.save_data();
                if enabled {
                    return self.handle_update_action(Action::Automatic);
                }
            }
            Action::Manual | Action::Automatic => {
                let manual = matches!(action, Action::Manual);
                if !panel.checking
                    && (manual || self.data.settings.auto_check_app_updates)
                    && panel.cache.allowed(manual, Utc::now())
                {
                    panel.checking = true;
                    return Task::perform(app_update::check(panel.cache.current()), |r| {
                        Message::Updates(Action::Checked(r))
                    });
                }
            }
            Action::Checked(result) => {
                panel.checking = false;
                panel.open_failed = false;
                panel.cache.record(result, Utc::now());
                if let Err(e) = panel.cache.save(&self.storage) {
                    self.push_log(format!("app-update.json: {e}"));
                }
            }
            Action::Open => {
                if let Some(url) = panel.cache.release_url() {
                    panel.open_failed = !open_release(&url);
                }
            }
            Action::Copy => {
                if let Some(url) = panel.cache.release_url() {
                    return iced::clipboard::write(url);
                }
            }
        }
        Task::none()
    }

    pub(super) fn update_button(&self) -> Element<'_, Message> {
        let s = i18n::tr(self.data.settings.language);
        let panel = &self.updates;
        let mut label = column![
            row![
                text(format!("v{VERSION}")).size(14),
                Space::new().width(Length::Fill),
                icons::render(icons::ICON_CHEVRON_RIGHT, 15., MUTED)
            ]
            .align_y(Alignment::Center)
        ]
        .spacing(4);
        if panel.cache.available().is_some() {
            label = label.push(text(format!("● {}", s.update_badge)).size(12).color(BLUE));
        }
        let selected = panel.visible;
        tooltip(
            button(label)
                .width(Length::Fill)
                .padding(8)
                .style(move |theme, status| {
                    if selected {
                        button::secondary(theme, status)
                    } else {
                        button::text(theme, status)
                    }
                })
                .on_press(Message::Updates(Action::Toggle)),
            text(s.update_title),
            tooltip::Position::Top,
        )
        .style(container::rounded_box)
        .into()
    }

    pub(super) fn view_updates(&self) -> Element<'_, Message> {
        let s = i18n::tr(self.data.settings.language);
        let panel = &self.updates;
        let cache = &panel.cache;
        let available = cache.available();
        let mut body = column![
            row![
                text(s.update_title).size(22),
                Space::new().width(Length::Fill),
                button(text("×").size(23))
                    .style(button::text)
                    .on_press(Message::Updates(Action::Toggle))
            ]
            .align_y(Alignment::Center),
            rule::horizontal(1)
        ]
        .spacing(16);
        if let Some(version) = available {
            body = body
                .push(
                    row![
                        icons::render(icons::ICON_UPDATE, 48., BLUE),
                        column![
                            text(format!("{} v{version}", s.update_available)).size(26),
                            text(format!("{} v{VERSION}", s.update_installed)).color(MUTED)
                        ]
                        .spacing(4)
                    ]
                    .spacing(14)
                    .align_y(Alignment::Center),
                )
                .push(
                    row![
                        icons::render(icons::ICON_PACKAGE, 28., MUTED),
                        column![
                            text(app_update::ARCHIVE).size(17),
                            text(s.update_archive).size(14).color(MUTED)
                        ]
                        .spacing(4)
                    ]
                    .spacing(14)
                    .align_y(Alignment::Center),
                );
        } else {
            body = body.push(text(format!("{} v{VERSION}", s.update_installed)).size(20));
            if cache.last_success().is_some() && cache.error.is_none() {
                body = body.push(text(s.update_latest).color(MUTED));
            }
        }
        body = body.push(rule::horizontal(1)).push(
            column![
                checkbox(self.data.settings.auto_check_app_updates)
                    .label(s.update_automatic)
                    .on_toggle(|v| Message::Updates(Action::SetAutomatic(v))),
                container(text(s.update_daily).size(13).color(MUTED))
                    .padding(iced::Padding::default().left(28))
            ]
            .spacing(4),
        );
        if let Some(time) = cache.last_success() {
            body = body.push(
                text(format!(
                    "{}: {}",
                    s.update_last,
                    time.with_timezone(&Local).format("%d.%m.%Y %H:%M")
                ))
                .size(14)
                .color(MUTED),
            );
        }
        if let Some(error) = &cache.error {
            let mut reason = match error {
                CheckError::Network => s.update_network.to_owned(),
                CheckError::Invalid => s.update_invalid.to_owned(),
                CheckError::Missing => s.update_missing.to_owned(),
                CheckError::PendingAssets => s.update_pending.to_owned(),
                CheckError::Rejected => s.update_rejected.to_owned(),
                CheckError::Limited(until) => format!(
                    "{} {}",
                    s.update_limited,
                    until.with_timezone(&Local).format("%d.%m.%Y %H:%M:%S")
                ),
            };
            if cache.last_success().is_some() {
                reason.push_str(&format!(". {}", s.update_stale));
            }
            body = body.push(text(reason).size(14).color(Color::from_rgb(1., 0.72, 0.38)));
        }
        if panel.open_failed {
            if let Some(url) = cache.release_url() {
                body = body
                    .push(text(format!("{}: {url}", s.update_failed)).size(14))
                    .push(button(s.update_copy).on_press(Message::Updates(Action::Copy)));
            }
        }
        let check = button(
            row![
                icons::render(icons::ICON_REFRESH, 16., Color::WHITE),
                text(if panel.checking {
                    s.update_checking
                } else {
                    s.update_now
                })
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .style(button::secondary)
        .padding([10, 14])
        .on_press_maybe(
            (!panel.checking && !panel.waiting_for_limit())
                .then_some(Message::Updates(Action::Manual)),
        );
        let mut actions = row![check].spacing(12);
        if available.is_some() {
            actions = actions.push(
                button(
                    row![
                        icons::render(icons::ICON_EXTERNAL_LINK, 16., Color::WHITE),
                        text(s.update_open)
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding([10, 14])
                .on_press(Message::Updates(Action::Open)),
            );
        }
        let card = container(body.push(actions.wrap()))
            .padding(24)
            .width(Length::Fill)
            .max_width(580)
            .style(|_| container::Style {
                background: Some(Background::Color(Color::from_rgb(0.10, 0.11, 0.14))),
                border: Border {
                    color: Color::from_rgb(0.27, 0.3, 0.36),
                    width: 1.,
                    radius: 12.into(),
                },
                ..Default::default()
            });
        container(scrollable(container(card).center_x(Length::Fill)))
            .center_y(Length::Fill)
            .into()
    }
}

#[cfg(windows)]
fn open_release(url: &str) -> bool {
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
    let path: Vec<u16> = url.encode_utf16().chain([0]).collect();
    // ShellExecuteW uses the registered HTTPS handler. The UTF-16 buffer lives through the call.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            std::ptr::null(),
            path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    result as isize > 32
}

#[cfg(not(windows))]
fn open_release(url: &str) -> bool {
    super::open_url_in_browser(url).is_ok()
}
