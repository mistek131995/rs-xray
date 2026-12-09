#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod i18n;

use std::path::PathBuf;
use std::sync::Arc;

use iced::widget::{
    button, column, container, pick_list, row, scrollable, text, text_input, Space,
};
use iced::{Alignment, Background, Border, Color, Element, Length, Subscription, Task, Theme};
use rsxray_core::models::{InstalledCore, Language, ProxyNode, RemoteCoreRelease, RoutingMode};
use rsxray_core::parser::{fetch_subscription, parse_nodes_from_text};
use rsxray_core::storage::{AppData, Storage};
use rsxray_core::sysproxy::set_system_proxy;
use rsxray_core::xray::config::generate_xray_config;
use rsxray_core::xray::manager::{CoreManager, measure_tcp_latency};
use tokio::sync::{Mutex, mpsc};
use uuid::Uuid;

const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");

fn load_window_icon() -> Option<iced::window::Icon> {
    let img = image::load_from_memory(ICON_PNG).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    iced::window::icon::from_rgba(img.into_raw(), width, height).ok()
}

fn main() -> iced::Result {
    iced::application(App::new, App::update, App::view)
        .title("RsXray — Universal VPN Client")
        .theme(App::theme)
        .window(iced::window::Settings {
            size: (960.0, 660.0).into(),
            icon: load_window_icon(),
            ..Default::default()
        })
        .subscription(App::subscription)
        .run()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Servers,
    Cores,
    Logs,
}

struct App {
    tab: Tab,
    storage: Arc<Storage>,
    data: AppData,
    core_manager: Arc<Mutex<CoreManager>>,
    installed_cores: Vec<InstalledCore>,
    remote_releases: Vec<RemoteCoreRelease>,
    is_connected: bool,
    is_busy: bool,
    status_message: String,
    import_input: String,
    logs: Vec<String>,
    log_tx: mpsc::UnboundedSender<String>,
    log_rx: Arc<Mutex<Option<mpsc::UnboundedReceiver<String>>>>,
}

#[derive(Debug, Clone)]
enum Message {
    SwitchTab(Tab),
    ToggleConnect,
    ConnectFinished(Result<(), String>),
    DisconnectFinished,
    SelectNode(Uuid),
    DeleteNode(Uuid),
    PingNode(Uuid),
    PingAll,
    PingResult(Uuid, Option<u64>),
    ImportInputChanged(String),
    ImportFromInput,
    PasteAndImport,
    ImportFinished(Result<Vec<ProxyNode>, String>),
    SelectRoutingMode(RoutingMode),
    ToggleSystemProxy(bool),
    SelectLanguage(Language),
    SelectCoreVersion(String),
    FetchReleases,
    ReleasesFetched(Result<Vec<RemoteCoreRelease>, String>),
    InstallRelease(usize),
    ReleaseInstalled(Result<InstalledCore, String>),
    DeleteCoreVersion(String),
    LogLine(String),
    ClearLogs,
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let storage = Arc::new(Storage::new().expect("Failed to initialize storage"));
        let data = storage.load().unwrap_or_default();
        let core_manager = Arc::new(Mutex::new(CoreManager::new(storage.data_dir())));
        let installed_cores = {
            let mgr = core_manager.blocking_lock();
            mgr.list_installed_versions().unwrap_or_default()
        };

        let (log_tx, log_rx) = mpsc::unbounded_channel();

        let initial_tr = i18n::tr(data.settings.language);
        let initial_status = initial_tr.status_ready.to_string();
        let initial_log = initial_tr.log_initialized.to_string();

        let mut app = Self {
            tab: Tab::Dashboard,
            storage,
            data,
            core_manager,
            installed_cores,
            remote_releases: Vec::new(),
            is_connected: false,
            is_busy: false,
            status_message: initial_status,
            import_input: String::new(),
            logs: vec![initial_log],
            log_tx,
            log_rx: Arc::new(Mutex::new(Some(log_rx))),
        };

        if app.data.settings.active_core_version.is_none() {
            if let Some(first) = app.installed_cores.first() {
                app.data.settings.active_core_version = Some(first.version.clone());
            }
        }

        (app, Task::none())
    }

    fn theme(&self) -> Theme {
        Theme::Dark
    }

    fn save_data(&self) {
        let _ = self.storage.save(&self.data);
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        self.logs.push(msg.into());
        if self.logs.len() > 500 {
            let drain_count = self.logs.len() - 500;
            self.logs.drain(0..drain_count);
        }
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::SwitchTab(tab) => {
                self.tab = tab;
                Task::none()
            }
            Message::ToggleConnect => {
                let s = i18n::tr(self.data.settings.language);
                if self.is_busy {
                    return Task::none();
                }
                if self.is_connected {
                    self.is_busy = true;
                    self.status_message = s.status_disconnecting.to_string();
                    let mgr = self.core_manager.clone();
                    let sys_proxy = self.data.settings.enable_system_proxy;
                    let http_port = self.data.settings.http_port;
                    return Task::perform(
                        async move {
                            mgr.lock().await.stop().await;
                            if sys_proxy {
                                let _ = set_system_proxy(false, http_port);
                            }
                        },
                        |_| Message::DisconnectFinished,
                    );
                }

                let Some(node_id) = self.data.settings.active_node_id else {
                    self.status_message = s.status_select_server_first.to_string();
                    return Task::none();
                };
                let Some(node) = self.data.nodes.iter().find(|n| n.id == node_id).cloned() else {
                    self.status_message = s.status_server_not_found.to_string();
                    return Task::none();
                };
                let Some(core_ver) = self.data.settings.active_core_version.clone() else {
                    self.status_message = s.status_install_core_first.to_string();
                    self.tab = Tab::Cores;
                    return Task::none();
                };
                let Some(core) = self
                    .installed_cores
                    .iter()
                    .find(|c| c.version == core_ver)
                    .cloned()
                else {
                    self.status_message = format!("{}: {core_ver}", s.status_core_not_found);
                    return Task::none();
                };

                self.is_busy = true;
                self.status_message = format!("{} {}...", s.status_connecting, node.name);
                let config = generate_xray_config(&node, &self.data.settings);
                let mgr = self.core_manager.clone();
                let log_tx = self.log_tx.clone();
                let sys_proxy = self.data.settings.enable_system_proxy;
                let http_port = self.data.settings.http_port;

                Task::perform(
                    async move {
                        let bin = PathBuf::from(&core.binary_path);
                        mgr.lock()
                            .await
                            .start(&bin, &config, log_tx)
                            .await
                            .map_err(|e| e.to_string())?;
                        if sys_proxy {
                            set_system_proxy(true, http_port).map_err(|e| e.to_string())?;
                        }
                        Ok(())
                    },
                    Message::ConnectFinished,
                )
            }
            Message::ConnectFinished(res) => {
                let s = i18n::tr(self.data.settings.language);
                self.is_busy = false;
                match res {
                    Ok(()) => {
                        self.is_connected = true;
                        self.status_message = s.status_connected_msg.to_string();
                        self.push_log(format!("[RsXray] {}", s.status_connected_msg));
                    }
                    Err(err) => {
                        self.is_connected = false;
                        self.status_message = format!("{}: {err}", s.status_error_prefix);
                        self.push_log(format!("[RsXray] {}: {err}", s.status_error_prefix));
                    }
                }
                Task::none()
            }
            Message::DisconnectFinished => {
                let s = i18n::tr(self.data.settings.language);
                self.is_busy = false;
                self.is_connected = false;
                self.status_message = s.status_disconnected_msg.to_string();
                self.push_log(format!("[RsXray] {}", s.status_disconnected_msg));
                Task::none()
            }
            Message::SelectNode(id) => {
                self.data.settings.active_node_id = Some(id);
                self.save_data();
                Task::none()
            }
            Message::DeleteNode(id) => {
                self.data.nodes.retain(|n| n.id != id);
                if self.data.settings.active_node_id == Some(id) {
                    self.data.settings.active_node_id = self.data.nodes.first().map(|n| n.id);
                }
                self.save_data();
                Task::none()
            }
            Message::PingNode(id) => {
                let Some(node) = self.data.nodes.iter().find(|n| n.id == id) else {
                    return Task::none();
                };
                let server = node.server.clone();
                let port = node.port;
                Task::perform(
                    async move {
                        let ms = measure_tcp_latency(&server, port).await;
                        (id, ms)
                    },
                    |(id, ms)| Message::PingResult(id, ms),
                )
            }
            Message::PingAll => {
                let tasks: Vec<Task<Message>> = self
                    .data
                    .nodes
                    .iter()
                    .map(|n| {
                        let id = n.id;
                        let server = n.server.clone();
                        let port = n.port;
                        Task::perform(
                            async move { (id, measure_tcp_latency(&server, port).await) },
                            |(id, ms)| Message::PingResult(id, ms),
                        )
                    })
                    .collect();
                Task::batch(tasks)
            }
            Message::PingResult(id, ms) => {
                if let Some(node) = self.data.nodes.iter_mut().find(|n| n.id == id) {
                    node.latency_ms = ms;
                }
                self.save_data();
                Task::none()
            }
            Message::ImportInputChanged(val) => {
                self.import_input = val;
                Task::none()
            }
            Message::PasteAndImport => {
                let s = i18n::tr(self.data.settings.language);
                if let Ok(mut cb) = arboard::Clipboard::new() {
                    if let Ok(text) = cb.get_text() {
                        self.import_input = text;
                        return self.update(Message::ImportFromInput);
                    }
                }
                self.status_message = s.status_clipboard_empty.to_string();
                Task::none()
            }
            Message::ImportFromInput => {
                let s = i18n::tr(self.data.settings.language);
                let input = self.import_input.trim().to_string();
                if input.is_empty() {
                    return Task::none();
                }
                self.status_message = s.status_importing.to_string();
                Task::perform(
                    async move {
                        if input.starts_with("http://") || input.starts_with("https://") {
                            let sub = fetch_subscription(&input, None)
                                .await
                                .map_err(|e| e.to_string())?;
                            Ok(sub.nodes)
                        } else {
                            parse_nodes_from_text(&input, None).map_err(|e| e.to_string())
                        }
                    },
                    Message::ImportFinished,
                )
            }
            Message::ImportFinished(res) => {
                let s = i18n::tr(self.data.settings.language);
                match res {
                    Ok(nodes) => {
                        let count = nodes.len();
                        if self.data.settings.active_node_id.is_none() {
                            self.data.settings.active_node_id = nodes.first().map(|n| n.id);
                        }
                        self.data.nodes.extend(nodes);
                        self.import_input.clear();
                        self.save_data();
                        self.status_message = format!("{}: {count}", s.status_imported);
                        self.push_log(format!("[RsXray] {}: {count}", s.status_imported));
                    }
                    Err(err) => {
                        self.status_message = format!("{}: {err}", s.status_import_failed);
                        self.push_log(format!("[RsXray] {}: {err}", s.status_import_failed));
                    }
                }
                Task::none()
            }
            Message::SelectRoutingMode(mode) => {
                self.data.settings.routing_mode = mode;
                self.save_data();
                Task::none()
            }
            Message::ToggleSystemProxy(enabled) => {
                self.data.settings.enable_system_proxy = enabled;
                self.save_data();
                if self.is_connected {
                    let _ = set_system_proxy(enabled, self.data.settings.http_port);
                }
                Task::none()
            }
            Message::SelectLanguage(lang) => {
                self.data.settings.language = lang;
                self.status_message = i18n::tr(lang).status_ready.to_string();
                self.save_data();
                Task::none()
            }
            Message::SelectCoreVersion(ver) => {
                let s = i18n::tr(self.data.settings.language);
                self.data.settings.active_core_version = Some(ver.clone());
                self.save_data();
                self.status_message = format!("{}: {ver}", s.status_switched_core);
                Task::none()
            }
            Message::FetchReleases => {
                let s = i18n::tr(self.data.settings.language);
                self.status_message = s.status_fetching_releases.to_string();
                Task::perform(
                    async {
                        CoreManager::fetch_available_releases()
                            .await
                            .map_err(|e| e.to_string())
                    },
                    Message::ReleasesFetched,
                )
            }
            Message::ReleasesFetched(res) => {
                let s = i18n::tr(self.data.settings.language);
                match res {
                    Ok(rels) => {
                        self.status_message = format!("{}: {}", s.status_found_releases, rels.len());
                        self.remote_releases = rels;
                    }
                    Err(err) => {
                        self.status_message = format!("{}: {err}", s.status_fetch_failed);
                    }
                }
                Task::none()
            }
            Message::InstallRelease(idx) => {
                let s = i18n::tr(self.data.settings.language);
                let Some(rel) = self.remote_releases.get(idx).cloned() else {
                    return Task::none();
                };
                self.status_message = format!("{} {}...", s.status_downloading, rel.tag_name);
                let mgr = self.core_manager.clone();
                Task::perform(
                    async move {
                        mgr.lock()
                            .await
                            .install_release(&rel)
                            .await
                            .map_err(|e| e.to_string())
                    },
                    Message::ReleaseInstalled,
                )
            }
            Message::ReleaseInstalled(res) => {
                let s = i18n::tr(self.data.settings.language);
                match res {
                    Ok(core) => {
                        self.status_message = format!("{}: {}", s.status_installed, core.version);
                        self.push_log(format!("[RsXray] {}: {}", s.status_installed, core.version));
                        if self.data.settings.active_core_version.is_none() {
                            self.data.settings.active_core_version = Some(core.version.clone());
                            self.save_data();
                        }
                        if let Ok(list) = self.core_manager.blocking_lock().list_installed_versions()
                        {
                            self.installed_cores = list;
                        }
                    }
                    Err(err) => {
                        self.status_message = format!("{}: {err}", s.status_install_failed);
                    }
                }
                Task::none()
            }
            Message::DeleteCoreVersion(ver) => {
                let _ = self.core_manager.blocking_lock().delete_version(&ver);
                if let Ok(list) = self.core_manager.blocking_lock().list_installed_versions() {
                    self.installed_cores = list;
                }
                if self.data.settings.active_core_version.as_deref() == Some(ver.as_str()) {
                    self.data.settings.active_core_version =
                        self.installed_cores.first().map(|c| c.version.clone());
                    self.save_data();
                }
                Task::none()
            }
            Message::LogLine(line) => {
                self.push_log(line);
                Task::none()
            }
            Message::ClearLogs => {
                self.logs.clear();
                Task::none()
            }
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        #[derive(Clone)]
        struct LogRxHandle(Arc<Mutex<Option<mpsc::UnboundedReceiver<String>>>>);

        impl std::hash::Hash for LogRxHandle {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                0u8.hash(state);
            }
        }

        fn build_log_stream(
            handle: &LogRxHandle,
        ) -> std::pin::Pin<Box<dyn iced::futures::Stream<Item = Message> + Send>> {
            let rx_arc = handle.0.clone();
            Box::pin(iced::stream::channel(
                100,
                move |mut output: iced::futures::channel::mpsc::Sender<Message>| async move {
                    let maybe_rx = rx_arc.lock().await.take();
                    if let Some(mut rx) = maybe_rx {
                        while let Some(line) = rx.recv().await {
                            let _ = output.try_send(Message::LogLine(line));
                        }
                    }
                    std::future::pending::<()>().await;
                },
            ))
        }

        Subscription::run_with(LogRxHandle(self.log_rx.clone()), build_log_stream)
    }

    fn view(&self) -> Element<'_, Message> {
        let sidebar = self.view_sidebar();
        let content = match self.tab {
            Tab::Dashboard => self.view_dashboard(),
            Tab::Servers => self.view_servers(),
            Tab::Cores => self.view_cores(),
            Tab::Logs => self.view_logs(),
        };

        let body = row![
            sidebar,
            container(content)
                .width(Length::Fill)
                .height(Length::Fill)
                .padding(24)
        ]
        .height(Length::Fill);

        let s = i18n::tr(self.data.settings.language);
        let status_bar = container(
            row![
                text(if self.is_connected {
                    s.status_connected
                } else {
                    s.status_disconnected
                })
                .size(13)
                .color(if self.is_connected {
                    Color::from_rgb(0.25, 0.85, 0.45)
                } else {
                    Color::from_rgb(0.6, 0.6, 0.65)
                }),
                Space::new().width(20),
                text(&self.status_message).size(13),
                Space::new().width(Length::Fill),
                text(format!(
                    "SOCKS5: 127.0.0.1:{} | HTTP: 127.0.0.1:{}",
                    self.data.settings.socks_port, self.data.settings.http_port
                ))
                .size(12)
                .color(Color::from_rgb(0.55, 0.58, 0.65)),
            ]
            .align_y(Alignment::Center),
        )
        .padding([8, 16])
        .width(Length::Fill)
        .style(|_| container::Style {
            background: Some(Background::Color(Color::from_rgb(0.08, 0.09, 0.11))),
            border: Border {
                color: Color::from_rgb(0.18, 0.2, 0.24),
                width: 1.0,
                radius: 0.0.into(),
            },
            ..Default::default()
        });

        column![body, status_bar].into()
    }

    fn view_sidebar(&self) -> Element<'_, Message> {
        let s = i18n::tr(self.data.settings.language);
        let nav_btn = |label: &'static str, tab: Tab| {
            let active = self.tab == tab;
            button(text(label).size(15))
                .width(Length::Fill)
                .padding([10, 14])
                .style(move |theme, status| {
                    if active {
                        button::primary(theme, status)
                    } else {
                        button::text(theme, status)
                    }
                })
                .on_press(Message::SwitchTab(tab))
        };

        container(
            column![
                text("RsXray").size(22),
                text(s.app_subtitle).size(12).color(Color::from_rgb(0.5, 0.55, 0.65)),
                Space::new().height(20),
                nav_btn(s.nav_dashboard, Tab::Dashboard),
                nav_btn(s.nav_servers, Tab::Servers),
                nav_btn(s.nav_cores, Tab::Cores),
                nav_btn(s.nav_logs, Tab::Logs),
                Space::new().height(Length::Fill),
                pick_list(
                    vec![Language::Russian, Language::English],
                    Some(self.data.settings.language),
                    Message::SelectLanguage,
                )
                .width(Length::Fill),
                text("v0.1.0-alpha")
                    .size(11)
                    .color(Color::from_rgb(0.45, 0.48, 0.55)),
            ]
            .spacing(8),
        )
        .width(200)
        .height(Length::Fill)
        .padding(16)
        .style(|_| container::Style {
            background: Some(Background::Color(Color::from_rgb(0.10, 0.11, 0.14))),
            border: Border {
                color: Color::from_rgb(0.18, 0.2, 0.24),
                width: 1.0,
                radius: 0.0.into(),
            },
            ..Default::default()
        })
        .into()
    }

    fn view_dashboard(&self) -> Element<'_, Message> {
        let s = i18n::tr(self.data.settings.language);
        let active_node = self
            .data
            .settings
            .active_node_id
            .and_then(|id| self.data.nodes.iter().find(|n| n.id == id));

        let node_card = match active_node {
            Some(node) => column![
                text(&node.name).size(18),
                text(format!("{} • {}:{}", node.protocol, node.server, node.port))
                    .size(13)
                    .color(Color::from_rgb(0.6, 0.65, 0.72)),
            ],
            None => column![
                text(s.no_server_selected).size(18),
                text(s.go_to_servers_hint)
                    .size(13)
                    .color(Color::from_rgb(0.6, 0.65, 0.72)),
            ],
        };

        let connect_label = if self.is_busy {
            s.btn_working
        } else if self.is_connected {
            s.btn_disconnect
        } else {
            s.btn_connect
        };

        let core_versions: Vec<String> = self
            .installed_cores
            .iter()
            .map(|c| c.version.clone())
            .collect();

        let routing_modes = vec![
            i18n::routing_label(self.data.settings.language, RoutingMode::GlobalProxy).to_string(),
            i18n::routing_label(self.data.settings.language, RoutingMode::BypassLanAndRu)
                .to_string(),
        ];
        let active_routing_label =
            i18n::routing_label(self.data.settings.language, self.data.settings.routing_mode)
                .to_string();

        column![
            text(s.dashboard_title).size(24),
            container(
                row![
                    node_card.spacing(4),
                    Space::new().width(Length::Fill),
                    button(text(connect_label).size(16))
                        .padding([12, 28])
                        .style(move |theme, status| {
                            if self.is_connected {
                                button::danger(theme, status)
                            } else {
                                button::primary(theme, status)
                            }
                        })
                        .on_press(Message::ToggleConnect),
                ]
                .align_y(Alignment::Center)
            )
            .padding(20)
            .width(Length::Fill)
            .style(|_| container::Style {
                background: Some(Background::Color(Color::from_rgb(0.13, 0.14, 0.18))),
                border: Border {
                    color: Color::from_rgb(0.22, 0.25, 0.30),
                    width: 1.0,
                    radius: 8.0.into(),
                },
                ..Default::default()
            }),
            row![
                column![
                    text(s.label_active_core).size(13),
                    pick_list(
                        core_versions,
                        self.data.settings.active_core_version.clone(),
                        Message::SelectCoreVersion,
                    )
                    .placeholder(s.placeholder_no_core)
                    .width(220),
                ]
                .spacing(6),
                column![
                    text(s.label_routing_mode).size(13),
                    pick_list(
                        routing_modes,
                        Some(active_routing_label),
                        move |label| {
                            let mode = if label == "Global Proxy" || label == "Весь трафик" {
                                RoutingMode::GlobalProxy
                            } else {
                                RoutingMode::BypassLanAndRu
                            };
                            Message::SelectRoutingMode(mode)
                        },
                    )
                    .width(240),
                ]
                .spacing(6),
                column![
                    text(s.label_system_proxy).size(13),
                    button(text(if self.data.settings.enable_system_proxy {
                        s.state_enabled
                    } else {
                        s.state_disabled
                    }))
                    .style(move |t, st| {
                        if self.data.settings.enable_system_proxy {
                            button::primary(t, st)
                        } else {
                            button::secondary(t, st)
                        }
                    })
                    .on_press(Message::ToggleSystemProxy(
                        !self.data.settings.enable_system_proxy
                    )),
                ]
                .spacing(6),
            ]
            .spacing(24),
        ]
        .spacing(20)
        .into()
    }

    fn view_servers(&self) -> Element<'_, Message> {
        let s = i18n::tr(self.data.settings.language);
        let import_bar = row![
            text_input(s.import_placeholder, &self.import_input)
                .on_input(Message::ImportInputChanged)
                .on_submit(Message::ImportFromInput)
                .padding(10)
                .width(Length::Fill),
            button(s.btn_import)
                .padding([10, 16])
                .on_press(Message::ImportFromInput),
            button(s.btn_paste_import)
                .padding([10, 16])
                .on_press(Message::PasteAndImport),
            button(s.btn_ping_all)
                .padding([10, 16])
                .on_press(Message::PingAll),
        ]
        .spacing(8);

        let list: Vec<Element<'_, Message>> = self
            .data
            .nodes
            .iter()
            .map(|node| {
                let is_active = self.data.settings.active_node_id == Some(node.id);
                let latency_str = node
                    .latency_ms
                    .map(|ms| format!("{ms} ms"))
                    .unwrap_or_else(|| "—".to_string());

                container(
                    row![
                        column![
                            text(&node.name).size(15),
                            text(format!("{} • {}:{}", node.protocol, node.server, node.port))
                                .size(12)
                                .color(Color::from_rgb(0.6, 0.65, 0.72)),
                        ]
                        .spacing(3),
                        Space::new().width(Length::Fill),
                        text(latency_str)
                            .size(13)
                            .color(Color::from_rgb(0.45, 0.85, 0.55)),
                        button(s.btn_ping).on_press(Message::PingNode(node.id)),
                        button(if is_active { s.btn_selected } else { s.btn_select })
                            .style(move |t, s| {
                                if is_active {
                                    button::primary(t, s)
                                } else {
                                    button::secondary(t, s)
                                }
                            })
                            .on_press(Message::SelectNode(node.id)),
                        button("✕")
                            .style(button::danger)
                            .on_press(Message::DeleteNode(node.id)),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding(12)
                .width(Length::Fill)
                .style(move |_| container::Style {
                    background: Some(Background::Color(if is_active {
                        Color::from_rgb(0.15, 0.19, 0.26)
                    } else {
                        Color::from_rgb(0.12, 0.13, 0.16)
                    })),
                    border: Border {
                        color: Color::from_rgb(0.22, 0.25, 0.30),
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    ..Default::default()
                })
                .into()
            })
            .collect();

        let servers_body: Element<'_, Message> = if list.is_empty() {
            container(
                text(s.empty_servers)
                    .size(14)
                    .color(Color::from_rgb(0.55, 0.58, 0.65)),
            )
            .padding(24)
            .width(Length::Fill)
            .into()
        } else {
            scrollable(column(list).spacing(8)).height(Length::Fill).into()
        };

        column![
            text(s.servers_title).size(24),
            import_bar,
            servers_body,
        ]
        .spacing(16)
        .into()
    }

    fn view_cores(&self) -> Element<'_, Message> {
        let s = i18n::tr(self.data.settings.language);
        let installed: Vec<Element<'_, Message>> = self
            .installed_cores
            .iter()
            .map(|c| {
                let is_active =
                    self.data.settings.active_core_version.as_deref() == Some(c.version.as_str());
                let ver = c.version.clone();
                let ver_del = c.version.clone();
                container(
                    row![
                        text(format!("Xray {}", c.version)).size(15),
                        Space::new().width(Length::Fill),
                        button(if is_active { s.btn_active } else { s.btn_use })
                            .style(move |t, st| {
                                if is_active {
                                    button::primary(t, st)
                                } else {
                                    button::secondary(t, st)
                                }
                            })
                            .on_press(Message::SelectCoreVersion(ver)),
                        button(s.btn_delete)
                            .style(button::danger)
                            .on_press(Message::DeleteCoreVersion(ver_del)),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding(12)
                .width(Length::Fill)
                .style(|_| container::Style {
                    background: Some(Background::Color(Color::from_rgb(0.12, 0.13, 0.16))),
                    border: Border {
                        color: Color::from_rgb(0.22, 0.25, 0.30),
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    ..Default::default()
                })
                .into()
            })
            .collect();

        let remote: Vec<Element<'_, Message>> = self
            .remote_releases
            .iter()
            .enumerate()
            .map(|(idx, rel)| {
                let already = self
                    .installed_cores
                    .iter()
                    .any(|c| c.version == rel.tag_name);
                let size_mb = rel.size_bytes as f64 / (1024.0 * 1024.0);

                container(
                    row![
                        column![
                            text(&rel.tag_name).size(15),
                            text(format!("{} • {:.1} MB", rel.published_at, size_mb))
                                .size(12)
                                .color(Color::from_rgb(0.6, 0.65, 0.72)),
                        ],
                        Space::new().width(Length::Fill),
                        if already {
                            button(s.btn_installed).style(button::secondary)
                        } else {
                            button(s.btn_download).on_press(Message::InstallRelease(idx))
                        }
                    ]
                    .align_y(Alignment::Center),
                )
                .padding(10)
                .width(Length::Fill)
                .style(|_| container::Style {
                    background: Some(Background::Color(Color::from_rgb(0.11, 0.12, 0.15))),
                    border: Border {
                        color: Color::from_rgb(0.2, 0.22, 0.26),
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    ..Default::default()
                })
                .into()
            })
            .collect();

        let installed_section: Element<'_, Message> = if installed.is_empty() {
            text(s.empty_installed_cores)
                .size(13)
                .color(Color::from_rgb(0.55, 0.58, 0.65))
                .into()
        } else {
            column(installed).spacing(6).into()
        };

        let remote_section: Element<'_, Message> = if remote.is_empty() {
            text(s.empty_remote_releases)
                .size(13)
                .color(Color::from_rgb(0.55, 0.58, 0.65))
                .into()
        } else {
            scrollable(column(remote).spacing(6)).height(Length::Fill).into()
        };

        column![
            row![
                text(s.cores_title).size(24),
                Space::new().width(Length::Fill),
                button(s.btn_check_releases).on_press(Message::FetchReleases),
            ]
            .align_y(Alignment::Center),
            text(s.label_installed).size(16),
            installed_section,
            text(s.label_available_github).size(16),
            remote_section,
        ]
        .spacing(12)
        .into()
    }

    fn view_logs(&self) -> Element<'_, Message> {
        let s = i18n::tr(self.data.settings.language);
        let lines: Vec<Element<'_, Message>> = self
            .logs
            .iter()
            .map(|l| text(l).size(12).into())
            .collect();

        column![
            row![
                text(s.logs_title).size(24),
                Space::new().width(Length::Fill),
                button(s.btn_clear).on_press(Message::ClearLogs),
            ]
            .align_y(Alignment::Center),
            container(scrollable(column(lines).spacing(4)).height(Length::Fill))
                .padding(12)
                .width(Length::Fill)
                .height(Length::Fill)
                .style(|_| container::Style {
                    background: Some(Background::Color(Color::from_rgb(0.07, 0.08, 0.10))),
                    border: Border {
                        color: Color::from_rgb(0.18, 0.2, 0.24),
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    ..Default::default()
                }),
        ]
        .spacing(12)
        .into()
    }
}
