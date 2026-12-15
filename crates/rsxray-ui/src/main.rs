#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod i18n;
mod icons;
mod single_instance;
mod updates;
mod vps_panel;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use iced::widget::{
    button, column, container, operation, pick_list, row, scrollable, text, text_input, tooltip,
    Space,
};
use iced::{Alignment, Background, Border, Color, Element, Length, Subscription, Task, Theme};
use rsxray_core::models::{
    ConnectionMode, InstalledCore, Language, Protocol, ProxyNode, RemoteCoreRelease, RoutingMode,
    Subscription as SubModel,
};
use rsxray_core::parser::{fetch_subscription, parse_nodes_from_text};
use rsxray_core::routing_lists::{
    ALLOW_DOMAINS_PRESETS, AllowDomainsStats, RoutingManager, RoutingSnapshot,
    normalize_custom_rule,
};
use rsxray_core::platform::MODES;
use rsxray_core::service_client::{
    install_service_elevated, is_service_running,
    uninstall_service_elevated,
};
use rsxray_core::storage::{AppData, Storage};
use rsxray_core::connection::{self, ConnectionManager};
use rsxray_core::tun::TunManager;
use rsxray_core::vps::manager::{
    TrafficOutcome, fetch_vps_status,
    add_inbound_on_server, control_xray_service, deploy_xray_server, fetch_vps_status_and_stats,
    fetch_xray_logs, regenerate_reality_keys, sync_server_config, uninstall_xray_on_server,
    update_inbound_on_server, upgrade_xray_on_server,
};
use rsxray_core::vps::models::ServerClient;
use rsxray_core::vps::server_config::to_proxy_node;
use rsxray_core::vps::ssh::invalidate_pooled_session;
use rsxray_core::xray::manager::{
    CoreManager, measure_proxy_url_latency, measure_tcp_latency, query_traffic_stats,
};
use tokio::sync::{Mutex, mpsc};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem};
use tray_icon::{MouseButton, TrayIcon, TrayIconBuilder, TrayIconEvent};
use uuid::Uuid;
use vps_panel::{ClientConnectionPreview, DeleteTarget, VpsMessage, VpsPanelState};

const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");

fn load_window_icon() -> Option<iced::window::Icon> {
    let img = image::load_from_memory(ICON_PNG).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    iced::window::icon::from_rgba(img.into_raw(), width, height).ok()
}

fn load_tray_icon(active: bool) -> Option<tray_icon::Icon> {
    let mut img = image::load_from_memory(ICON_PNG).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    if !active {
        for px in img.pixels_mut() {
            let luma = (0.299 * px[0] as f32 + 0.587 * px[1] as f32 + 0.114 * px[2] as f32) as u8;
            px[0] = luma;
            px[1] = luma;
            px[2] = luma;
            px[3] = (px[3] as u16 * 180 / 255) as u8;
        }
    }
    tray_icon::Icon::from_rgba(img.into_raw(), width, height).ok()
}

const APP_TITLE: &str = "RsXray — Universal VPN Client";

fn select_mode(settings: &mut rsxray_core::models::AppSettings, busy: bool, mode: ConnectionMode) -> bool {
    if busy || !MODES.contains(&mode) {
        return false;
    }
    settings.connection_mode = mode;
    settings.enable_system_proxy = mode == ConnectionMode::SystemProxy;
    settings.enable_tun = mode == ConnectionMode::Tun;
    true
}

#[test]
fn pending_connection_keeps_requested_mode_and_flags() {
    let mut settings = rsxray_core::models::AppSettings::default();
    assert!(select_mode(&mut settings, false, ConnectionMode::LocalOnly));
    for &mode in MODES {
        assert!(!select_mode(&mut settings, true, mode));
        assert_eq!(settings.connection_mode, ConnectionMode::LocalOnly);
        assert!(!settings.enable_tun && !settings.enable_system_proxy);
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct SwitchOutcome {
    reconnect_now: bool,
    restore_node_id: Option<Uuid>,
    session_lost: bool,
}

fn on_connect_finished(
    active_node_id: Option<Uuid>,
    connected_node_id: &mut Option<Uuid>,
    pending_reconnect: &mut bool,
    res: &Result<(ConnectionMode, Uuid), (String, bool)>,
) -> SwitchOutcome {
    match res {
        Ok((_, connected_id)) => {
            *connected_node_id = Some(*connected_id);
            let reconnect_now =
                std::mem::take(pending_reconnect) || active_node_id != Some(*connected_id);
            SwitchOutcome {
                reconnect_now,
                restore_node_id: None,
                session_lost: false,
            }
        }
        Err((_, true)) => {
            if std::mem::take(pending_reconnect) {
                SwitchOutcome {
                    reconnect_now: true,
                    restore_node_id: None,
                    session_lost: false,
                }
            } else {
                SwitchOutcome {
                    reconnect_now: false,
                    restore_node_id: *connected_node_id,
                    session_lost: false,
                }
            }
        }
        Err((_, false)) => {
            *pending_reconnect = false;
            *connected_node_id = None;
            SwitchOutcome {
                reconnect_now: false,
                restore_node_id: None,
                session_lost: true,
            }
        }
    }
}

#[test]
fn rapid_switch_a_b_c_triggers_reconnect_to_latest_node() {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let c = Uuid::new_v4();

    // Connected to A, user clicks B (in flight), then clicks C while busy.
    let mut connected = Some(a);
    let mut pending = true;
    let outcome = on_connect_finished(
        Some(c),
        &mut connected,
        &mut pending,
        &Ok((ConnectionMode::Tun, b)),
    );
    assert_eq!(connected, Some(b));
    assert!(!pending);
    assert!(outcome.reconnect_now);
    assert!(!outcome.session_lost);

    // Even if pending wasn't set (e.g. initial connect A -> user selected B while connecting),
    // mismatch between active_node_id and connected_id still triggers reconnect.
    let mut connected = None;
    let mut pending = false;
    let outcome = on_connect_finished(
        Some(b),
        &mut connected,
        &mut pending,
        &Ok((ConnectionMode::Tun, a)),
    );
    assert!(outcome.reconnect_now);

    // Final connect to C settles cleanly with no further reconnect.
    let outcome = on_connect_finished(
        Some(c),
        &mut connected,
        &mut pending,
        &Ok((ConnectionMode::Tun, c)),
    );
    assert_eq!(connected, Some(c));
    assert!(!outcome.reconnect_now);
}

#[test]
fn failed_switch_restores_previous_node_when_session_preserved() {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let c = Uuid::new_v4();

    // Switch A -> B fails, previous session preserved, no pending switch -> restore A.
    let mut connected = Some(a);
    let mut pending = false;
    let outcome = on_connect_finished(
        Some(b),
        &mut connected,
        &mut pending,
        &Err(("DNS failed".into(), true)),
    );
    assert!(!outcome.session_lost);
    assert!(!outcome.reconnect_now);
    assert_eq!(outcome.restore_node_id, Some(a));
    assert_eq!(connected, Some(a));

    // Switch A -> B fails with preserved session, but user already clicked C -> reconnect to C.
    let mut connected = Some(a);
    let mut pending = true;
    let outcome = on_connect_finished(
        Some(c),
        &mut connected,
        &mut pending,
        &Err(("DNS failed".into(), true)),
    );
    assert!(!outcome.session_lost);
    assert!(outcome.reconnect_now);
    assert_eq!(outcome.restore_node_id, None);

    // Unpreserved failure drops session.
    let mut connected = Some(a);
    let mut pending = true;
    let outcome = on_connect_finished(
        Some(b),
        &mut connected,
        &mut pending,
        &Err(("Rollback failed".into(), false)),
    );
    assert!(outcome.session_lost);
    assert!(!outcome.reconnect_now);
    assert_eq!(connected, None);
    assert!(!pending);
}

fn unsupported_mode(lang: Language) -> &'static str {
    match lang {
        Language::Russian => "Режим недоступен. Выберите «Только локально».",
        Language::English => "Mode unavailable. Select local ports only.",
    }
}

fn main() -> iced::Result {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new(connection::WORKER_ARG)) {
        #[cfg(target_os = "macos")]
        rsxray_core::macos::worker_main();
        #[cfg(not(target_os = "macos"))]
        if let Err(err) = connection::run_worker() {
            eprintln!("[RsXray] {err:#}");
            std::process::exit(1);
        }
        #[cfg(not(target_os = "macos"))]
        return Ok(());
    }
    if !single_instance::acquire_or_focus_existing(APP_TITLE) {
        return Ok(());
    }

    iced::application(App::new, App::update, App::view)
        .title(APP_TITLE)
        .theme(App::theme)
        .window(iced::window::Settings {
            size: (980.0, 680.0).into(),
            min_size: Some((560.0, 440.0).into()),
            icon: load_window_icon(),
            exit_on_close_request: false,
            ..Default::default()
        })
        .subscription(App::subscription)
        .run()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Cores,
    VpsPanel,
    Logs,
}

#[derive(Debug, Clone)]
struct ImportOutcome {
    subscription: Option<SubModel>,
    nodes: Vec<ProxyNode>,
}

struct TrayState {
    tray: TrayIcon,
    open_id: MenuId,
    toggle_id: MenuId,
    quit_id: MenuId,
}

struct App {
    updates: updates::Panel,
    tab: Tab,
    storage: Arc<Storage>,
    data: AppData,
    core_manager: Arc<Mutex<CoreManager>>,
    connection: Arc<Mutex<ConnectionManager>>,
    is_elevated: bool,
    installed_cores: Vec<InstalledCore>,
    remote_releases: Vec<RemoteCoreRelease>,
    is_fetching_releases: bool,
    downloading_release_idx: Option<usize>,
    active_mode: Option<ConnectionMode>,
    connected_node_id: Option<Uuid>,
    pending_reconnect: bool,
    is_busy: bool,
    quitting: bool,
    connected_at: Option<Instant>,
    last_stats: (u64, u64),
    speed_bps: (u64, u64),
    url_latency_ms: Option<u64>,
    status_message: String,
    import_input: String,
    collapsed_subs: HashSet<Uuid>,
    collapsed_manual: bool,
    logs: Vec<String>,
    logs_scroll_id: iced::widget::Id,
    log_tx: mpsc::UnboundedSender<String>,
    log_rx: Arc<Mutex<Option<mpsc::UnboundedReceiver<String>>>>,
    tray_state: Option<TrayState>,
    vps_panel: VpsPanelState,
    allow_domains_stats: AllowDomainsStats,
    routing: RoutingManager,
    routing_failed: bool,
    connect_after_routing: bool,
    custom_rule_input: String,
    service_running: bool,
    is_service_busy: bool,
    #[cfg(target_os = "macos")]
    macos_network_name: String,
}

#[derive(Debug, Clone)]
enum Message {
    Updates(updates::Action),
    SwitchTab(Tab),
    ToggleConnect,
    Reconnect,
    ConnectFinished(Result<(ConnectionMode, Uuid), (String, bool)>),
    DisconnectFinished(Result<(), String>),
    SelectNode(Uuid),
    DeleteNode(Uuid),
    PingNode(Uuid),
    PingAll,
    PingResult(Uuid, Option<u64>),
    RunUrlTest,
    UrlTestResult(Option<u64>),
    ImportInputChanged(String),
    ImportFromInput,
    PasteAndImport,
    ImportFinished(Result<ImportOutcome, String>),
    UpdateSubscription(Uuid),
    SubscriptionUpdated(Uuid, Result<ImportOutcome, String>),
    OpenSubscriptionUrl(Uuid),
    DeleteSubscription(Uuid),
    ToggleSubCollapse(Uuid),
    ToggleManualCollapse,
    SelectRoutingMode(RoutingMode),
    ToggleAllowDomainsList(String),
    SyncAllowDomainsLists,
    AllowDomainsSynced(u64, Result<Arc<RoutingSnapshot>, String>),
    CustomRuleInputChanged(String),
    AddCustomRule,
    RemoveCustomRule(String),
    SelectConnectionMode(ConnectionMode),
    SelectPingInterval(u64),
    RestartAsAdmin,
    InstallService,
    UninstallService,
    ServiceActionFinished(Result<bool, String>),
    ServiceStatusChecked(bool),
    SelectLanguage(Language),
    SelectCoreVersion(String),
    FetchReleases,
    ReleasesFetched(Result<Vec<RemoteCoreRelease>, String>),
    InstallRelease(usize),
    ReleaseInstalled(Result<InstalledCore, String>),
    DeleteCoreVersion(String),
    TelemetryTick,
    StatsResult(Option<(u64, u64)>),
    LogLine(String),
    CopyLogs,
    CopyEndpoint(u16),
    WindowOpened,
    ClearLogs,
    WindowCloseRequested(iced::window::Id),
    WindowActionRestore(Option<iced::window::Id>),
    TrayClicked(TrayIconEvent),
    TrayMenuClicked(MenuEvent),
    #[cfg(target_os = "macos")]
    RetryRecovery,
    #[cfg(target_os = "macos")]
    RefreshMacosNetwork,
    #[cfg(target_os = "macos")]
    MacosNetworkUpdated(String),
    #[cfg(not(windows))]
    RestoreOldestWindow,
    QuitApp,
    Vps(VpsMessage),
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let storage = Arc::new(Storage::new().expect("Failed to initialize storage"));
        let (recovery, data) = storage.load_for_startup();
        let data = data.unwrap_or_else(|err| {
            let recovery_error = recovery.as_ref().err()
                .map(|e| format!("\nNetwork recovery / Восстановление сети: {e:#}"))
                .unwrap_or_default();
            // Continuing with an empty state could overwrite locked credentials.
            rfd::MessageDialog::new().set_title(APP_TITLE)
                .set_description(format!("Cannot load state.json / Ошибка чтения state.json: {err:#}{recovery_error}"))
                .set_level(rfd::MessageLevel::Error).show();
            std::process::exit(1);
        });
        let core_manager = Arc::new(Mutex::new(CoreManager::new(storage.data_dir())));
        let is_elevated = cfg!(windows) && TunManager::is_elevated();
        let installed_cores = {
            let mgr = core_manager.blocking_lock();
            mgr.list_installed_versions().unwrap_or_default()
        };

        let (log_tx, log_rx) = mpsc::unbounded_channel();
        let initial_tr = i18n::tr(data.settings.language);
        let initial_status = initial_tr.status_ready.to_string();
        let initial_log = initial_tr.log_initialized.to_string();

        let tray_state = if cfg!(target_os = "macos") {
            None // AppKit needs a running event loop before creating a status item.
        } else {
            Self::create_tray(data.settings.language)
        };

        let routing = RoutingManager::new(storage.data_dir());

        let mut app = Self {
            updates: updates::Panel::new(&storage),
            tab: Tab::Dashboard,
            storage,
            data,
            core_manager,
            connection: Arc::new(Mutex::new(ConnectionManager::default())),
            is_elevated,
            installed_cores,
            remote_releases: Vec::new(),
            is_fetching_releases: false,
            downloading_release_idx: None,
            active_mode: None,
            connected_node_id: None,
            pending_reconnect: false,
            is_busy: false,
            quitting: false,
            connected_at: None,
            last_stats: (0, 0),
            speed_bps: (0, 0),
            url_latency_ms: None,
            status_message: initial_status,
            import_input: String::new(),
            collapsed_subs: HashSet::new(),
            collapsed_manual: false,
            logs: vec![initial_log],
            logs_scroll_id: iced::widget::Id::unique(),
            log_tx,
            log_rx: Arc::new(Mutex::new(Some(log_rx))),
            tray_state,
            vps_panel: VpsPanelState::default(),
            allow_domains_stats: AllowDomainsStats::default(),
            routing,
            routing_failed: false,
            connect_after_routing: false,
            custom_rule_input: String::new(),
            service_running: false,
            is_service_busy: false,
            #[cfg(target_os = "macos")]
            macos_network_name: String::new(),
        };

        let routes = app.prepare_routing(false);
        let check_updates = app.handle_update_action(updates::Action::Automatic);
        if let Err(err) = recovery {
            app.status_message = format!("{}: {err:#}", initial_tr.status_error_prefix);
            app.push_log(app.status_message.clone());
        }
        if !MODES.contains(&app.data.settings.connection_mode) {
            app.status_message = unsupported_mode(app.data.settings.language).into();
        }
        if app.data.settings.active_core_version.is_none() {
            if let Some(first) = app.installed_cores.first() {
                app.data.settings.active_core_version = Some(first.version.clone());
            }
        }

        #[cfg(target_os = "macos")]
        let initial_macos_network = if app.data.settings.connection_mode == ConnectionMode::SystemProxy {
            app.update(Message::RefreshMacosNetwork)
        } else {
            Task::none()
        };

        (
            app,
            Task::batch([
                routes,
                check_updates,
                if cfg!(windows) {
                    Task::perform(is_service_running(), Message::ServiceStatusChecked)
                } else {
                    #[cfg(target_os = "macos")]
                    {
                        initial_macos_network
                    }
                    #[cfg(not(target_os = "macos"))]
                    Task::none()
                },
            ]),
        )
    }

    fn create_tray(lang: Language) -> Option<TrayState> {
        let s = i18n::tr(lang);
        let menu = Menu::new();
        let open_item = MenuItem::new(s.tray_open, true, None);
        let toggle_item = MenuItem::new(s.tray_toggle, true, None);
        let quit_item = MenuItem::new(s.tray_quit, true, None);
        let open_id = open_item.id().clone();
        let toggle_id = toggle_item.id().clone();
        let quit_id = quit_item.id().clone();

        let _ = menu.append(&open_item);
        let _ = menu.append(&toggle_item);
        let _ = menu.append(&quit_item);

        let icon = load_tray_icon(false)?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("RsXray")
            .with_icon(icon)
            .build()
            .ok()?;

        Some(TrayState {
            tray,
            open_id,
            toggle_id,
            quit_id,
        })
    }

    fn update_tray_icon(&self) {
        if let Some(ts) = &self.tray_state {
            if let Some(icon) = load_tray_icon(self.active_mode.is_some()) {
                let _ = ts.tray.set_icon(Some(icon));
            }
        }
    }

    fn theme(&self) -> Theme {
        Theme::Dark
    }

    fn save_data(&self) -> bool {
        if let Err(err) = self.storage.save(&self.data) {
            rfd::MessageDialog::new().set_title(APP_TITLE)
                .set_description(format!("Changes not saved / Изменения не сохранены: {err:#}"))
                .set_level(rfd::MessageLevel::Error).show();
            return false;
        }
        true
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        self.logs.push(msg.into());
        if self.logs.len() > 500 {
            let drain_count = self.logs.len() - 500;
            self.logs.drain(0..drain_count);
        }
    }

    fn prepare_routing(&mut self, refresh: bool) -> Task<Message> {
        self.routing_failed = false;
        if self.data.settings.routing_mode != RoutingMode::AllowDomains {
            self.routing.cancel();
            return self.apply_routing();
        }
        if !refresh && let Some(snapshot) = self.routing.snapshot(&self.data.settings) {
            self.routing.cancel();
            self.allow_domains_stats = snapshot.stats();
            return self.apply_routing();
        }
        let job = self.routing.begin(&self.data.settings, refresh);
        let revision = job.revision();
        Task::perform(
            async move { job.run().await.map_err(|e| format!("{e:#}")) },
            move |result| Message::AllowDomainsSynced(revision, result),
        )
    }

    fn apply_routing(&mut self) -> Task<Message> {
        if self.quitting {
            return Task::none();
        }
        if self.is_busy {
            self.connect_after_routing = true;
            return Task::none();
        }
        if std::mem::take(&mut self.connect_after_routing) || self.active_mode.is_some() {
            return self.start_connection_task();
        }
        Task::none()
    }

    fn start_connection_task(&mut self) -> Task<Message> {
        let s = i18n::tr(self.data.settings.language);
        if !MODES.contains(&self.data.settings.connection_mode) {
            self.status_message = unsupported_mode(self.data.settings.language).into();
            return Task::none();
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

        if cfg!(windows) && self.data.settings.connection_mode == ConnectionMode::Tun
            && !self.is_elevated
            && !self.service_running
        {
            self.status_message = s.status_tun_requires_admin.to_string();
            return Task::none();
        }

        let snapshot = self.routing.snapshot(&self.data.settings);
        if self.data.settings.routing_mode == RoutingMode::AllowDomains
            && (snapshot.is_none() || self.routing.loading())
        {
            self.connect_after_routing = true;
            self.status_message = s.allow_domains_syncing.to_string();
            if !self.routing.loading() {
                return self.prepare_routing(false);
            }
            return Task::none();
        }
        self.is_busy = true;
        self.pending_reconnect = false;
        self.status_message = if self.active_mode.is_some() {
            s.status_reconnecting.to_string()
        } else {
            format!("{} {}...", s.status_connecting, node.name)
        };
        let connection = self.connection.clone();
        let settings = self.data.settings.clone();
        let logs = self.log_tx.clone();
        let use_service = self.service_running && !self.is_elevated;
        Task::perform(
            async move {
                let mode = settings.connection_mode;
                let mut manager = connection.lock().await;
                match manager
                    .connect(node, settings, core, use_service, logs, snapshot)
                    .await
                {
                    Ok(()) => Ok((mode, node_id)),
                    Err(err) => Err((err.message, err.session_preserved)),
                }
            },
            Message::ConnectFinished,
        )
    }

    fn stop_connection_task(&mut self) -> Task<Message> {
        let s = i18n::tr(self.data.settings.language);
        self.is_busy = true;
        self.pending_reconnect = false;
        self.status_message = s.status_disconnecting.to_string();
        let connection = self.connection.clone();
        Task::perform(
            async move {
                connection.lock().await.disconnect().await.map_err(|e| format!("{e:#}"))
            },
            Message::DisconnectFinished,
        )
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Updates(action) => self.handle_update_action(action),
            Message::SwitchTab(tab) => {
                self.updates.visible = false;
                self.tab = tab;
                if tab == Tab::Cores
                    && self.remote_releases.is_empty()
                    && !self.is_fetching_releases
                {
                    return self.update(Message::FetchReleases);
                }
                if tab == Tab::VpsPanel {
                    let target_id = self
                        .vps_panel
                        .selected_server_id
                        .filter(|id| self.data.vps_servers.iter().any(|v| v.id == *id))
                        .or_else(|| self.data.vps_servers.first().map(|v| v.id));
                    if let Some(id) = target_id {
                        if !self.vps_panel.is_server_busy(id) {
                            if let Some(srv) = self.data.vps_servers.iter().find(|v| v.id == id) {
                                if srv.last_status.is_none() {
                                    return self.handle_vps_message(VpsMessage::RefreshStatus(id));
                                }
                            }
                        }
                    }
                }
                Task::none()
            }
            Message::ToggleConnect => {
                if self.is_busy {
                    return Task::none();
                }
                if self.active_mode.is_some() {
                    return self.stop_connection_task();
                }
                if std::mem::take(&mut self.connect_after_routing) {
                    let s = i18n::tr(self.data.settings.language);
                    self.status_message = s.status_disconnected_msg.to_string();
                    return Task::none();
                }
                self.start_connection_task()
            }
            Message::Reconnect => {
                if self.is_busy {
                    self.pending_reconnect = true;
                    return Task::none();
                }
                self.pending_reconnect = false;
                self.start_connection_task()
            }
            Message::ConnectFinished(res) => {
                let s = i18n::tr(self.data.settings.language);
                self.is_busy = false;
                if self.quitting {
                    self.pending_reconnect = false;
                    return self.stop_connection_task();
                }
                let outcome = on_connect_finished(
                    self.data.settings.active_node_id,
                    &mut self.connected_node_id,
                    &mut self.pending_reconnect,
                    &res,
                );
                match res {
                    Ok((mode, _)) => {
                        self.active_mode = Some(mode);
                        self.connected_at = Some(Instant::now());
                        self.last_stats = (0, 0);
                        self.speed_bps = (0, 0);
                        self.url_latency_ms = None;
                        self.status_message = s.status_connected_msg.to_string();
                        self.push_log(format!("[RsXray] {}", s.status_connected_msg));
                        self.update_tray_icon();
                        if outcome.reconnect_now {
                            return self.start_connection_task();
                        }
                        if self.connect_after_routing && !self.routing.loading() {
                            return self.apply_routing();
                        }
                        return self.update(Message::RunUrlTest);
                    }
                    Err((err, _)) => {
                        if outcome.session_lost {
                            self.connect_after_routing = false;
                            self.active_mode = None;
                            self.connected_at = None;
                        } else if let Some(prev_id) = outcome.restore_node_id {
                            if self.data.settings.active_node_id != Some(prev_id) {
                                self.data.settings.active_node_id = Some(prev_id);
                                self.save_data();
                            }
                        }
                        self.status_message = format!("{}: {err}", s.status_error_prefix);
                        self.push_log(format!("[RsXray] {}: {err}", s.status_error_prefix));
                        self.update_tray_icon();
                        if outcome.reconnect_now {
                            return self.start_connection_task();
                        }
                    }
                }
                Task::none()
            }
            Message::DisconnectFinished(res) => {
                self.connect_after_routing = false;
                self.pending_reconnect = false;
                let s = i18n::tr(self.data.settings.language);
                self.is_busy = false;
                self.active_mode = None;
                self.connected_node_id = None;
                self.connected_at = None;
                self.speed_bps = (0, 0);
                self.url_latency_ms = None;
                #[cfg(target_os = "macos")]
                if res.is_err() { self.quitting = false; }
                self.status_message = match res {
                    Ok(()) => s.status_disconnected_msg.to_string(),
                    Err(err) => format!("{}: {err}", s.status_error_prefix),
                };
                self.push_log(format!("[RsXray] {}", self.status_message));
                if self.quitting {
                    return iced::exit();
                }
                self.update_tray_icon();
                Task::none()
            }
            Message::SelectNode(id) => {
                let changed = self.data.settings.active_node_id != Some(id);
                self.data.settings.active_node_id = Some(id);
                self.save_data();
                if changed && self.active_mode.is_some() {
                    return self.update(Message::Reconnect);
                }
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
            Message::RunUrlTest => {
                if self.active_mode.is_none() {
                    return Task::none();
                }
                let socks_port = self.data.settings.socks_port;
                Task::perform(
                    async move { measure_proxy_url_latency(socks_port).await },
                    Message::UrlTestResult,
                )
            }
            Message::UrlTestResult(ms) => {
                if self.active_mode.is_none() || self.is_busy {
                    return Task::none();
                }
                let s = i18n::tr(self.data.settings.language);
                self.url_latency_ms = ms;
                match ms {
                    Some(v) => self.push_log(format!("[RsXray] {}: {v} ms", s.status_url_test_ok)),
                    None => self.push_log(format!("[RsXray] {}", s.status_url_test_fail)),
                }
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
                            Ok(ImportOutcome {
                                subscription: Some(sub.subscription),
                                nodes: sub.nodes,
                            })
                        } else {
                            let nodes =
                                parse_nodes_from_text(&input, None).map_err(|e| e.to_string())?;
                            Ok(ImportOutcome {
                                subscription: None,
                                nodes,
                            })
                        }
                    },
                    Message::ImportFinished,
                )
            }
            Message::ImportFinished(res) => {
                let s = i18n::tr(self.data.settings.language);
                match res {
                    Ok(outcome) => {
                        let count = outcome.nodes.len();
                        let ping_tasks: Vec<Task<Message>> = outcome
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
                        if let Some(sub) = outcome.subscription {
                            self.data.subscriptions.push(sub);
                        }
                        if self.data.settings.active_node_id.is_none() {
                            self.data.settings.active_node_id = outcome.nodes.first().map(|n| n.id);
                        }
                        self.data.nodes.extend(outcome.nodes);
                        self.import_input.clear();
                        self.save_data();
                        self.status_message = format!("{}: {count}", s.status_imported);
                        self.push_log(format!("[RsXray] {}: {count}", s.status_imported));
                        return Task::batch(ping_tasks);
                    }
                    Err(err) => {
                        self.status_message = format!("{}: {err}", s.status_import_failed);
                        self.push_log(format!("[RsXray] {}: {err}", s.status_import_failed));
                    }
                }
                Task::none()
            }
            Message::UpdateSubscription(sub_id) => {
                let Some(sub) = self.data.subscriptions.iter().find(|s| s.id == sub_id).cloned()
                else {
                    return Task::none();
                };
                let s = i18n::tr(self.data.settings.language);
                self.status_message = s.status_importing.to_string();
                Task::perform(
                    async move {
                        let imported = fetch_subscription(&sub.url, Some(sub.name))
                            .await
                            .map_err(|e| e.to_string())?;
                        Ok(ImportOutcome {
                            subscription: Some(imported.subscription),
                            nodes: imported.nodes,
                        })
                    },
                    move |res| Message::SubscriptionUpdated(sub_id, res),
                )
            }
            Message::SubscriptionUpdated(sub_id, res) => {
                let s = i18n::tr(self.data.settings.language);
                match res {
                    Ok(outcome) => {
                        let old_active_name = self
                            .data
                            .settings
                            .active_node_id
                            .and_then(|id| self.data.nodes.iter().find(|n| n.id == id))
                            .map(|n| n.name.clone());

                        self.data.nodes.retain(|n| n.subscription_id != Some(sub_id));
                        let mut new_nodes = outcome.nodes;
                        for n in &mut new_nodes {
                            n.subscription_id = Some(sub_id);
                        }

                        if let Some(mut new_sub) = outcome.subscription {
                            new_sub.id = sub_id;
                            if let Some(slot) =
                                self.data.subscriptions.iter_mut().find(|x| x.id == sub_id)
                            {
                                *slot = new_sub;
                            }
                        }

                        if let Some(name) = old_active_name {
                            if let Some(found) = new_nodes.iter().find(|n| n.name == name) {
                                self.data.settings.active_node_id = Some(found.id);
                            }
                        }
                        let ping_tasks: Vec<Task<Message>> = new_nodes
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
                        self.data.nodes.extend(new_nodes);
                        self.save_data();
                        self.status_message = s.status_sub_updated.to_string();
                        self.push_log(format!("[RsXray] {}", s.status_sub_updated));
                        return Task::batch(ping_tasks);
                    }
                    Err(err) => {
                        self.status_message = format!("{}: {err}", s.status_import_failed);
                    }
                }
                Task::none()
            }
            Message::DeleteSubscription(sub_id) => {
                self.data.subscriptions.retain(|s| s.id != sub_id);
                self.collapsed_subs.remove(&sub_id);
                self.data.nodes.retain(|n| n.subscription_id != Some(sub_id));
                if let Some(active_id) = self.data.settings.active_node_id {
                    if !self.data.nodes.iter().any(|n| n.id == active_id) {
                        self.data.settings.active_node_id = self.data.nodes.first().map(|n| n.id);
                    }
                }
                self.save_data();
                Task::none()
            }
            Message::OpenSubscriptionUrl(sub_id) => {
                if let Some(sub) = self.data.subscriptions.iter().find(|s| s.id == sub_id) {
                    if let Err(e) = open_url_in_browser(&sub.url) {
                        self.status_message = e;
                    }
                }
                Task::none()
            }
            Message::ToggleSubCollapse(sub_id) => {
                if !self.collapsed_subs.remove(&sub_id) {
                    self.collapsed_subs.insert(sub_id);
                }
                Task::none()
            }
            Message::ToggleManualCollapse => {
                self.collapsed_manual = !self.collapsed_manual;
                Task::none()
            }
            Message::SelectRoutingMode(mode) => {
                self.data.settings.routing_mode = mode;
                self.save_data();
                self.prepare_routing(false)
            }
            Message::ToggleAllowDomainsList(path) => {
                if let Some(pos) = self
                    .data
                    .settings
                    .allow_domains_lists
                    .iter()
                    .position(|p| p == &path)
                {
                    self.data.settings.allow_domains_lists.remove(pos);
                } else {
                    self.data.settings.allow_domains_lists.push(path);
                }
                self.save_data();
                self.prepare_routing(false)
            }
            Message::SyncAllowDomainsLists => self.prepare_routing(true),
            Message::AllowDomainsSynced(revision, result) => {
                let Some(result) = self.routing.finish(revision, result) else {
                    return Task::none();
                };
                let s = i18n::tr(self.data.settings.language);
                match result {
                    Ok(stats) => {
                        self.allow_domains_stats = stats;
                        self.status_message = format!(
                            "allow-domains: {} / {} IP",
                            stats.domain_count, stats.ip_count
                        );
                        self.apply_routing()
                    }
                    Err(err) => {
                        self.connect_after_routing = false;
                        self.routing_failed = true;
                        self.status_message = format!("{}: {err}", s.status_error_prefix);
                        self.push_log(self.status_message.clone());
                        Task::none()
                    }
                }
            }
            Message::CustomRuleInputChanged(val) => {
                self.custom_rule_input = val;
                Task::none()
            }
            Message::AddCustomRule => {
                let mut added = false;
                for token in self
                    .custom_rule_input
                    .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
                {
                    let Some(normalized) = normalize_custom_rule(token) else {
                        continue;
                    };
                    if !self
                        .data
                        .settings
                        .custom_allow_domains
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(&normalized))
                    {
                        self.data.settings.custom_allow_domains.push(normalized);
                        added = true;
                    }
                }
                self.custom_rule_input.clear();
                if added {
                    self.save_data();
                    if self.data.settings.routing_mode == RoutingMode::AllowDomains {
                        return self.prepare_routing(false);
                    }
                }
                Task::none()
            }
            Message::RemoveCustomRule(entry) => {
                let prev_len = self.data.settings.custom_allow_domains.len();
                self.data
                    .settings
                    .custom_allow_domains
                    .retain(|e| e != &entry);
                if self.data.settings.custom_allow_domains.len() != prev_len {
                    self.save_data();
                    if self.data.settings.routing_mode == RoutingMode::AllowDomains {
                        return self.prepare_routing(false);
                    }
                }
                Task::none()
            }
            Message::SelectPingInterval(secs) => {
                self.data.settings.ping_interval_secs = secs;
                self.save_data();
                Task::none()
            }
            Message::SelectConnectionMode(mode) => {
                if !select_mode(&mut self.data.settings, self.is_busy, mode) {
                    return Task::none();
                }
                let s = i18n::tr(self.data.settings.language);
                self.save_data();

                if cfg!(windows) && mode == ConnectionMode::Tun && !self.is_elevated && !self.service_running {
                    self.status_message = s.status_tun_requires_admin.to_string();
                    return Task::perform(is_service_running(), Message::ServiceStatusChecked);
                }
                if self.active_mode.is_some() {
                    return self.update(Message::Reconnect);
                }
                #[cfg(target_os = "macos")]
                if mode == ConnectionMode::SystemProxy {
                    return self.update(Message::RefreshMacosNetwork);
                }
                Task::none()
            }
            Message::InstallService => {
                if self.is_service_busy {
                    return Task::none();
                }
                let s = i18n::tr(self.data.settings.language);
                self.is_service_busy = true;
                self.status_message = s.service_installing.to_string();
                Task::perform(
                    async move {
                        let res = tokio::task::spawn_blocking(install_service_elevated)
                            .await
                            .map_err(|e| e.to_string())
                            .and_then(|r| r.map_err(|e| format!("{e:#}")));
                        res?;
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        Ok(is_service_running().await)
                    },
                    Message::ServiceActionFinished,
                )
            }
            Message::UninstallService => {
                if self.is_service_busy || self.active_mode.is_some() || self.is_busy {
                    return Task::none();
                }
                self.is_service_busy = true;
                Task::perform(
                    async move {
                        let res = tokio::task::spawn_blocking(uninstall_service_elevated)
                            .await
                            .map_err(|e| e.to_string())
                            .and_then(|r| r.map_err(|e| format!("{e:#}")));
                        res?;
                        Ok(false)
                    },
                    Message::ServiceActionFinished,
                )
            }
            Message::ServiceActionFinished(res) => {
                let s = i18n::tr(self.data.settings.language);
                self.is_service_busy = false;
                match res {
                    Ok(running) => {
                        self.service_running = running;
                        self.status_message = if running {
                            s.service_installed_msg.to_string()
                        } else {
                            s.service_uninstalled_msg.to_string()
                        };
                    }
                    Err(err) => {
                        self.status_message = format!("{}: {err}", s.status_error_prefix);
                    }
                }
                Task::none()
            }
            Message::ServiceStatusChecked(running) => {
                self.service_running = running;
                Task::none()
            }
            Message::RestartAsAdmin => {
                single_instance::release();
                match TunManager::restart_as_admin() {
                    Ok(()) => self.update(Message::QuitApp),
                    Err(e) => {
                        let _ = single_instance::acquire_or_focus_existing(APP_TITLE);
                        self.status_message = e.to_string();
                        Task::none()
                    }
                }
            }
            Message::SelectLanguage(lang) => {
                self.data.settings.language = lang;
                self.status_message = i18n::tr(lang).status_ready.to_string();
                self.save_data();
                Task::none()
            }
            Message::SelectCoreVersion(ver) => {
                let s = i18n::tr(self.data.settings.language);
                let changed = self.data.settings.active_core_version.as_deref() != Some(ver.as_str());
                self.data.settings.active_core_version = Some(ver.clone());
                self.save_data();
                self.status_message = format!("{}: {ver}", s.status_switched_core);
                if changed && self.active_mode.is_some() {
                    return self.update(Message::Reconnect);
                }
                Task::none()
            }
            Message::FetchReleases => {
                if self.is_fetching_releases {
                    return Task::none();
                }
                let s = i18n::tr(self.data.settings.language);
                self.is_fetching_releases = true;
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
                self.is_fetching_releases = false;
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
                if self.downloading_release_idx.is_some() {
                    return Task::none();
                }
                let s = i18n::tr(self.data.settings.language);
                let Some(rel) = self.remote_releases.get(idx).cloned() else {
                    return Task::none();
                };
                self.downloading_release_idx = Some(idx);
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
                self.downloading_release_idx = None;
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
            Message::TelemetryTick => {
                if self.active_mode.is_none() || self.is_busy {
                    return Task::none();
                }
                let status = match self.connection.try_lock() {
                    Ok(mut manager) => manager.worker_exited(),
                    Err(_) => return Task::none(),
                };
                match status {
                    Ok(true) => {
                        let s = i18n::tr(self.data.settings.language);
                        return self.update(Message::DisconnectFinished(Err(
                            s.status_xray_exited.to_string(),
                        )));
                    }
                    Err(err) => self.push_log(format!("[RsXray] {err:#}")),
                    Ok(false) => {}
                }
                let secs = self.connected_at.map(|t| t.elapsed().as_secs()).unwrap_or(0);
                if secs % 2 == 0 {
                    if let Some(core_ver) = &self.data.settings.active_core_version {
                        if let Some(core) =
                            self.installed_cores.iter().find(|c| &c.version == core_ver)
                        {
                            let bin = PathBuf::from(&core.binary_path);
                            let api_port = self.data.settings.api_port;
                            return Task::perform(
                                async move { query_traffic_stats(&bin, api_port).await },
                                Message::StatsResult,
                            );
                        }
                    }
                }
                Task::none()
            }
            Message::StatsResult(Some((up, down))) => {
                if self.active_mode.is_none() || self.is_busy {
                    return Task::none();
                }
                let d_up = up.saturating_sub(self.last_stats.0) / 2;
                let d_down = down.saturating_sub(self.last_stats.1) / 2;
                self.last_stats = (up, down);
                self.speed_bps = (d_up, d_down);
                Task::none()
            }
            Message::StatsResult(None) => Task::none(),
            Message::LogLine(line) => {
                if self.vps_panel.wizard_busy || !self.vps_panel.busy_servers.is_empty() {
                    self.vps_panel.deploy_logs.push(line.clone());
                }
                self.push_log(line);
                if self.tab == Tab::Logs {
                    return operation::snap_to(
                        self.logs_scroll_id.clone(),
                        scrollable::RelativeOffset::END,
                    );
                }
                Task::none()
            }
            Message::WindowOpened => {
                if self.tray_state.is_none() {
                    self.tray_state = Self::create_tray(self.data.settings.language);
                }
                Task::none()
            }
            Message::CopyEndpoint(port) => iced::clipboard::write(format!("127.0.0.1:{port}")),
            Message::CopyLogs => {
                let s = i18n::tr(self.data.settings.language);
                let joined = self.logs.join("\n");
                if let Ok(mut cb) = arboard::Clipboard::new() {
                    if cb.set_text(joined).is_ok() {
                        self.status_message = s.status_logs_copied.to_string();
                    }
                }
                Task::none()
            }
            Message::ClearLogs => {
                self.logs.clear();
                Task::none()
            }
            Message::WindowCloseRequested(id) => {
                if self.tray_state.is_some() {
                    if cfg!(target_os = "macos") {
                        iced::window::minimize(id, true)
                    } else {
                        iced::window::set_mode(id, iced::window::Mode::Hidden)
                    }
                } else {
                    self.update(Message::QuitApp)
                }
            }
            Message::WindowActionRestore(Some(id)) => Task::batch([
                iced::window::set_mode(id, iced::window::Mode::Windowed),
                iced::window::minimize(id, false),
                iced::window::gain_focus(id),
            ]),
            Message::WindowActionRestore(None) => Task::none(),
            Message::TrayClicked(ev) => {
                if matches!(ev, TrayIconEvent::Click { button: MouseButton::Left, .. }) {
                    return iced::window::oldest().map(Message::WindowActionRestore);
                }
                Task::none()
            }
            Message::TrayMenuClicked(ev) => {
                if let Some(ts) = &self.tray_state {
                    if ev.id() == &ts.open_id {
                        return iced::window::oldest().map(Message::WindowActionRestore);
                    }
                    if ev.id() == &ts.toggle_id {
                        return self.update(Message::ToggleConnect);
                    }
                    if ev.id() == &ts.quit_id {
                        return self.update(Message::QuitApp);
                    }
                }
                Task::none()
            }
            #[cfg(target_os = "macos")]
            Message::RetryRecovery => {
                let connection = self.connection.clone();
                let storage = self.storage.clone();
                self.is_busy = true;
                self.quitting = false;
                Task::perform(async move {
                    connection.lock().await.disconnect().await.map_err(|e| e.to_string())?;
                    ConnectionManager::recover(storage.data_dir()).map_err(|e| e.to_string())
                }, Message::DisconnectFinished)
            }
            #[cfg(target_os = "macos")]
            Message::RefreshMacosNetwork => Task::perform(
                async {
                    tokio::task::spawn_blocking(rsxray_core::macos::primary_name)
                        .await
                        .unwrap_or_default()
                },
                Message::MacosNetworkUpdated,
            ),
            #[cfg(target_os = "macos")]
            Message::MacosNetworkUpdated(name) => {
                self.macos_network_name = name;
                Task::none()
            }
            #[cfg(not(windows))]
            Message::RestoreOldestWindow => iced::window::oldest().map(Message::WindowActionRestore),
            Message::QuitApp => {
                if self.vps_panel.deployment_unsaved {
                    if self.storage.save(&self.data).is_err() {
                        let question = if self.data.settings.language == Language::Russian {
                            "Сервер настроен, но данные не сохранены. Выйти без сохранения?"
                        } else {
                            "Server deployed, but changes are unsaved. Quit without saving?"
                        };
                        let answer = rfd::MessageDialog::new().set_title(APP_TITLE)
                            .set_level(rfd::MessageLevel::Warning)
                            .set_buttons(rfd::MessageButtons::YesNo)
                            .set_description(question).show();
                        if answer != rfd::MessageDialogResult::Yes {
                            self.tab = Tab::VpsPanel;
                            return Task::none();
                        }
                    } else {
                        self.vps_panel.deployment_save_result(true);
                    }
                }
                self.quitting = true;
                if self.is_busy {
                    // Finish the in-flight command before closing the session pipe.
                    Task::none()
                } else {
                    self.stop_connection_task()
                }
            }
            Message::Vps(vps_msg) => self.handle_vps_message(vps_msg),
        }
    }

    fn save_deployment(&mut self) -> Task<Message> {
        let saved = self.save_data();
        self.vps_panel.deployment_save_result(saved);
        let lang = self.data.settings.language;
        self.status_message = if saved {
            i18n::tr(lang).vps_deployed.to_owned()
        } else if lang == Language::Russian {
            "Сервер настроен. Повторите сохранение в панели VPS.".into()
        } else {
            "Server deployed. Retry saving in the VPS panel.".into()
        };
        Task::none()
    }

    fn handle_vps_message(&mut self, msg: VpsMessage) -> Task<Message> {
        let lang = self.data.settings.language;
        let ru = lang == Language::Russian;
        let s = i18n::tr(lang);

        match msg {
            VpsMessage::SelectServer(id) => {
                self.vps_panel.selected_server_id = Some(id);
                self.vps_panel.remote_logs = None;
                self.vps_panel.connection_preview = None;
                self.vps_panel.confirm_delete = None;
                self.vps_panel.editing_inbound_id = None;
                self.vps_panel.show_add_inbound = false;
                if !self.vps_panel.is_server_busy(id) {
                    if let Some(srv) = self.data.vps_servers.iter().find(|v| v.id == id) {
                        if srv.last_status.is_none() {
                            return self.handle_vps_message(VpsMessage::RefreshStatus(id));
                        }
                    }
                }
                Task::none()
            }
            VpsMessage::ToggleWizard(open) => {
                if open {
                    self.vps_panel.reset_ssh_form();
                } else {
                    self.vps_panel.editing_server_id = None;
                    self.vps_panel.deploy_logs.clear();
                }
                self.vps_panel.show_wizard = open;
                self.vps_panel.remote_logs = None;
                self.vps_panel.connection_preview = None;
                Task::none()
            }
            VpsMessage::EditServer(id) => {
                if let Some(srv) = self.data.vps_servers.iter().find(|v| v.id == id).cloned() {
                    let mut srv = srv;
                    match srv.ssh_auth() {
                        Ok(auth) => {
                            srv.auth = auth;
                            self.vps_panel.load_server_into_form(&srv);
                        }
                        Err(err) => {
                            let msg = format!("{}: {err}", s.status_error_prefix);
                            self.status_message = msg.clone();
                            rfd::MessageDialog::new()
                                .set_title(APP_TITLE)
                                .set_description(msg)
                                .set_level(rfd::MessageLevel::Error)
                                .show();
                        }
                    }
                }
                Task::none()
            }
            VpsMessage::ToggleAddInbound(open) => {
                self.vps_panel.show_add_inbound = open;
                if !open {
                    self.vps_panel.editing_inbound_id = None;
                }
                Task::none()
            }
            VpsMessage::EditInbound(srv_id, ib_id) => {
                if let Some(srv) = self.data.vps_servers.iter().find(|v| v.id == srv_id) {
                    if let Some(ib) = srv.inbounds.iter().find(|i| i.id == ib_id) {
                        self.vps_panel.load_inbound_into_form(ib);
                    }
                }
                Task::none()
            }
            VpsMessage::FormName(v) => {
                self.vps_panel.form_name = v;
                Task::none()
            }
            VpsMessage::FormHost(v) => {
                self.vps_panel.form_host = v;
                Task::none()
            }
            VpsMessage::FormPort(v) => {
                self.vps_panel.form_port = v;
                Task::none()
            }
            VpsMessage::FormUser(v) => {
                self.vps_panel.form_user = v;
                Task::none()
            }
            VpsMessage::FormToggleAuthKey(v) => {
                self.vps_panel.form_use_key = v;
                Task::none()
            }
            VpsMessage::FormPassword(v) => {
                self.vps_panel.form_password = v;
                Task::none()
            }
            VpsMessage::FormKeyPath(v) => {
                self.vps_panel.form_key_path = v;
                Task::none()
            }
            VpsMessage::FormKeyPassphrase(v) => {
                self.vps_panel.form_key_passphrase = v;
                Task::none()
            }
            VpsMessage::PickSshKeyFile => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("SSH Private Key")
                        .pick_file()
                        .await
                        .map(|f| f.path().to_string_lossy().to_string())
                },
                |path| Message::Vps(VpsMessage::SshKeyFilePicked(path)),
            ),
            VpsMessage::SshKeyFilePicked(path) => {
                if let Some(p) = path {
                    self.vps_panel.form_key_path = p;
                }
                Task::none()
            }
            VpsMessage::IbProtocol(proto) => {
                self.vps_panel.apply_protocol_defaults(proto);
                Task::none()
            }
            VpsMessage::IbPort(v) => {
                self.vps_panel.ib_port = v;
                Task::none()
            }
            VpsMessage::IbTransport(t) => {
                self.vps_panel.ib_transport = t;
                Task::none()
            }
            VpsMessage::IbSecurity(sec) => {
                self.vps_panel.ib_security = sec;
                Task::none()
            }
            VpsMessage::IbSni(v) => {
                self.vps_panel.ib_sni = v;
                Task::none()
            }
            VpsMessage::IbPath(v) => {
                self.vps_panel.ib_path = v;
                Task::none()
            }
            VpsMessage::IbCertFile(v) => {
                self.vps_panel.ib_cert_file = v;
                Task::none()
            }
            VpsMessage::IbKeyFile(v) => {
                self.vps_panel.ib_key_file = v;
                Task::none()
            }
            VpsMessage::IbFirstClient(v) => {
                self.vps_panel.ib_first_client = v;
                Task::none()
            }
            VpsMessage::FormToggleBbr(v) => {
                self.vps_panel.form_bbr = v;
                Task::none()
            }
            VpsMessage::FormToggleFirewall(v) => {
                self.vps_panel.form_firewall = v;
                Task::none()
            }
            VpsMessage::FormToggleAddToClient(v) => {
                self.vps_panel.form_add_to_client = v;
                Task::none()
            }
            VpsMessage::RetryDeploymentSave => {
                if self.vps_panel.deployment_unsaved { self.save_deployment() } else { Task::none() }
            }
            VpsMessage::SaveAndDeploy | VpsMessage::DeployOnExisting(_) | VpsMessage::SaveWithoutDeploy
                if self.vps_panel.deployment_unsaved => Task::none(),
            VpsMessage::SaveAndDeploy => {
                let srv = match self.vps_panel.build_server_from_form(ru) {
                    Ok(v) => v,
                    Err(err) => {
                        self.status_message = err;
                        return Task::none();
                    }
                };
                let mut opts = match self.vps_panel.build_deploy_options(ru) {
                    Ok(o) => o,
                    Err(err) => {
                        self.status_message = err;
                        return Task::none();
                    }
                };
                opts.xray_version = self.data.settings.active_core_version.clone();
                self.vps_panel.deploy_logs.clear();
                self.vps_panel.wizard_busy = true;
                self.vps_panel.wizard_busy_label = Some(format!("{} {}...", s.vps_deploying, srv.host));
                self.status_message = format!("{} {}...", s.vps_deploying, srv.host);
                let log_tx = self.log_tx.clone();
                let srv_for_task = srv.clone();
                Task::perform(
                    async move {
                        deploy_xray_server(&srv_for_task, &opts, log_tx)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    },
                    move |res| Message::Vps(VpsMessage::DeployFinished(srv, res)),
                )
            }
            VpsMessage::SaveWithoutDeploy => {
                let form_srv = match self.vps_panel.build_server_from_form(ru) {
                    Ok(v) => v,
                    Err(err) => {
                        self.status_message = err;
                        return Task::none();
                    }
                };
                let srv_id = form_srv.id;
                if let Some(existing) = self.data.vps_servers.iter_mut().find(|v| v.id == srv_id) {
                    let original = existing.clone();
                    let old_host = existing.host.clone();
                    let old_port = existing.port;
                    let old_user = existing.username.clone();
                    let host_changed = existing.host != form_srv.host || existing.port != form_srv.port;
                    existing.name = form_srv.name;
                    existing.host = form_srv.host;
                    existing.port = form_srv.port;
                    existing.username = form_srv.username;
                    existing.auth = form_srv.auth;
                    if host_changed {
                        existing.host_key_fingerprint = None;
                    }
                    tokio::spawn(async move {
                        invalidate_pooled_session(&old_host, old_port, &old_user).await;
                    });
                    if !self.save_data() {
                        if let Some(server) = self.data.vps_servers.iter_mut().find(|v| v.id == srv_id) {
                            *server = original;
                        }
                        return Task::none();
                    }
                    self.vps_panel.editing_server_id = None;
                    self.vps_panel.show_wizard = false;
                    self.status_message = s.vps_saved.to_string();
                    return Task::none();
                }

                self.data.vps_servers.push(form_srv);
                if !self.save_data() { self.data.vps_servers.pop(); return Task::none(); }
                self.vps_panel.selected_server_id = Some(srv_id);
                self.vps_panel.show_wizard = false;
                self.vps_panel.reset_ssh_form();
                self.handle_vps_message(VpsMessage::RefreshStatus(srv_id))
            }
            VpsMessage::DeployFinished(mut srv, res) => {
                self.vps_panel.wizard_busy = false;
                self.vps_panel.wizard_busy_label = None;
                match res {
                    Ok((inbound, status, fp)) => {
                        let srv_id = srv.id;
                        srv.xray_installed = true;
                        srv.xray_version = status.xray_version.clone();
                        srv.os_info = status.os_name.clone();
                        srv.host_key_fingerprint = fp;
                        srv.last_status = Some(status);
                        if self.vps_panel.form_add_to_client {
                            if let Some(first_client) = inbound.clients.first() {
                                let node = to_proxy_node(&srv.host, &srv.name, &inbound, first_client);
                                self.data.nodes.push(node);
                            }
                        }
                        srv.inbounds.push(inbound);
                        self.data.vps_servers.push(srv);
                        self.vps_panel.deployed_new_server = Some(srv_id);
                        return self.save_deployment();
                    }
                    Err(err) => {
                        self.status_message = format!("{}: {err}", s.vps_deploy_failed);
                        self.vps_panel.deploy_logs.push(format!("[ERROR] {err}"));
                        let _ = self.log_tx.send(format!("[VPS ERROR] {err}"));
                    }
                }
                Task::none()
            }
            VpsMessage::DeployOnExisting(srv_id) => {
                let Some(srv) = self.data.vps_servers.iter().find(|v| v.id == srv_id).cloned()
                else {
                    return Task::none();
                };
                let mut opts = match self.vps_panel.build_deploy_options(ru) {
                    Ok(o) => o,
                    Err(err) => {
                        self.status_message = err;
                        return Task::none();
                    }
                };
                opts.xray_version = self.data.settings.active_core_version.clone();
                self.vps_panel.deploy_logs.clear();
                self.vps_panel.set_server_busy(
                    srv_id,
                    Some(format!("{} {}...", s.vps_deploying, srv.host)),
                );
                self.status_message = format!("{} {}...", s.vps_deploying, srv.host);
                let log_tx = self.log_tx.clone();
                Task::perform(
                    async move {
                        deploy_xray_server(&srv, &opts, log_tx)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    },
                    move |res| Message::Vps(VpsMessage::DeployExistingFinished(srv_id, res)),
                )
            }
            VpsMessage::DeployExistingFinished(srv_id, res) => {
                self.vps_panel.clear_server_busy(srv_id);
                match res {
                    Ok((inbound, status, fp)) => {
                        if let Some(srv) = self.data.vps_servers.iter_mut().find(|v| v.id == srv_id)
                        {
                            srv.xray_installed = true;
                            srv.xray_version = status.xray_version.clone();
                            srv.os_info = status.os_name.clone();
                            if srv.host_key_fingerprint.is_none() {
                                srv.host_key_fingerprint = fp;
                            }
                            srv.last_status = Some(status);
                            if self.vps_panel.form_add_to_client {
                                if let Some(first_client) = inbound.clients.first() {
                                    let node =
                                        to_proxy_node(&srv.host, &srv.name, &inbound, first_client);
                                    self.data.nodes.push(node);
                                }
                            }
                            srv.inbounds.push(inbound);
                        }
                        return self.save_deployment();
                    }
                    Err(err) => {
                        if err.contains("HOST_KEY_MISMATCH:") {
                            self.vps_panel.host_key_mismatch = Some((srv_id, err.clone()));
                        }
                        self.status_message = format!("{}: {err}", s.vps_deploy_failed);
                        self.vps_panel.deploy_logs.push(format!("[ERROR] {err}"));
                    }
                }
                Task::none()
            }
            VpsMessage::CreateInbound(srv_id) => {
                let Some(srv) = self.data.vps_servers.iter().find(|s| s.id == srv_id).cloned()
                else {
                    return Task::none();
                };
                let spec = match self.vps_panel.build_inbound_spec(ru) {
                    Ok(sp) => sp,
                    Err(err) => {
                        self.status_message = err;
                        return Task::none();
                    }
                };
                if srv.inbounds.iter().any(|i| i.port == spec.port) {
                    self.status_message = if ru {
                        format!("Порт {} уже используется другим Inbound", spec.port)
                    } else {
                        format!("Port {} is already used by another Inbound", spec.port)
                    };
                    return Task::none();
                }
                let open_fw = self.vps_panel.form_firewall;
                self.vps_panel.set_server_busy(
                    srv_id,
                    Some(format!("{} ({})...", s.vps_deploying, spec.protocol)),
                );
                self.status_message = format!("{} ({})...", s.vps_deploying, spec.protocol);
                Task::perform(
                    async move {
                        add_inbound_on_server(&srv, &spec, open_fw)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    },
                    move |res| Message::Vps(VpsMessage::InboundCreated(srv_id, res)),
                )
            }
            VpsMessage::InboundCreated(srv_id, res) => {
                self.vps_panel.clear_server_busy(srv_id);
                match res {
                    Ok(inbound) => {
                        if let Some(srv) = self.data.vps_servers.iter_mut().find(|s| s.id == srv_id)
                        {
                            srv.inbounds.push(inbound);
                        }
                        self.save_data();
                        self.vps_panel.show_add_inbound = false;
                        self.status_message = s.vps_inbound_created.to_string();
                        return self.handle_vps_message(VpsMessage::RefreshStatus(srv_id));
                    }
                    Err(err) => {
                        if err.contains("HOST_KEY_MISMATCH:") {
                            self.vps_panel.host_key_mismatch = Some((srv_id, err.clone()));
                        }
                        self.status_message = format!("{}: {err}", s.vps_inbound_failed);
                    }
                }
                Task::none()
            }
            VpsMessage::UpdateInbound(srv_id, ib_id) => {
                let Some(srv) = self.data.vps_servers.iter().find(|s| s.id == srv_id).cloned()
                else {
                    return Task::none();
                };
                let spec = match self.vps_panel.build_inbound_spec(ru) {
                    Ok(sp) => sp,
                    Err(err) => {
                        self.status_message = err;
                        return Task::none();
                    }
                };
                let open_fw = self.vps_panel.form_firewall;
                self.vps_panel.set_server_busy(
                    srv_id,
                    Some(
                        if ru {
                            "Применение изменений Inbound..."
                        } else {
                            "Updating Inbound..."
                        }
                        .to_string(),
                    ),
                );
                Task::perform(
                    async move {
                        update_inbound_on_server(&srv, ib_id, &spec, open_fw)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    },
                    move |res| Message::Vps(VpsMessage::InboundUpdated(srv_id, res)),
                )
            }
            VpsMessage::InboundUpdated(srv_id, res) => {
                self.vps_panel.clear_server_busy(srv_id);
                match res {
                    Ok(updated_inbounds) => {
                        if let Some(srv) = self.data.vps_servers.iter_mut().find(|s| s.id == srv_id)
                        {
                            srv.inbounds = updated_inbounds;
                        }
                        self.save_data();
                        self.vps_panel.show_add_inbound = false;
                        self.vps_panel.editing_inbound_id = None;
                        self.status_message = s.vps_inbound_updated.to_string();
                        return self.handle_vps_message(VpsMessage::RefreshStatus(srv_id));
                    }
                    Err(err) => {
                        if err.contains("HOST_KEY_MISMATCH:") {
                            self.vps_panel.host_key_mismatch = Some((srv_id, err.clone()));
                        }
                        self.status_message = format!("{}: {err}", s.vps_inbound_failed);
                    }
                }
                Task::none()
            }
            VpsMessage::RegenerateRealityKeys(srv_id, ib_id) => {
                let Some(srv) = self.data.vps_servers.iter().find(|s| s.id == srv_id).cloned()
                else {
                    return Task::none();
                };
                self.vps_panel.set_server_busy(
                    srv_id,
                    Some(
                        if ru {
                            "Генерация новых ключей REALITY..."
                        } else {
                            "Rotating REALITY keys..."
                        }
                        .to_string(),
                    ),
                );
                Task::perform(
                    async move {
                        regenerate_reality_keys(&srv, ib_id)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    },
                    move |res| Message::Vps(VpsMessage::ConfigSynced(srv_id, res)),
                )
            }
            VpsMessage::UpgradeXray(srv_id) => {
                let Some(srv) = self.data.vps_servers.iter().find(|s| s.id == srv_id).cloned()
                else {
                    return Task::none();
                };
                let target_ver = self.data.settings.active_core_version.clone();
                self.vps_panel.set_server_busy(srv_id, Some(s.vps_upgrading.to_string()));
                self.status_message = s.vps_upgrading.to_string();
                Task::perform(
                    async move {
                        upgrade_xray_on_server(&srv, target_ver.as_deref())
                            .await
                            .map_err(|e| format!("{e:#}"))
                    },
                    move |res| Message::Vps(VpsMessage::XrayUpgraded(srv_id, res)),
                )
            }
            VpsMessage::XrayUpgraded(srv_id, res) => {
                self.vps_panel.clear_server_busy(srv_id);
                match res {
                    Ok((status, traffic)) => {
                        if let Some(srv) = self.data.vps_servers.iter_mut().find(|v| v.id == srv_id)
                        {
                            srv.xray_installed = status.xray_installed;
                            srv.xray_version = status.xray_version.clone();
                            srv.os_info = status.os_name.clone();
                            srv.last_status = Some(status);
                        }
                        self.save_data();
                        self.status_message = s.vps_upgraded.to_string();
                        if traffic == TrafficOutcome::ApiUnavailable {
                            self.status_message.push_str(" · ");
                            self.status_message.push_str(s.vps_traffic_warning);
                        }
                    }
                    Err(err) => {
                        self.status_message = format!("{}: {err}", s.status_error_prefix);
                    }
                }
                Task::none()
            }
            VpsMessage::XrayUninstalled(srv_id, res) => {
                self.vps_panel.clear_server_busy(srv_id);
                let ru = self.data.settings.language == Language::Russian;
                match res {
                    Ok(status) => {
                        if let Some(srv) = self.data.vps_servers.iter_mut().find(|v| v.id == srv_id)
                        {
                            srv.xray_installed = status.xray_installed;
                            srv.xray_version = status.xray_version.clone();
                            srv.inbounds.clear();
                            srv.last_status = Some(status);
                        }
                        self.vps_panel.remote_logs = None;
                        self.vps_panel.connection_preview = None;
                        self.save_data();
                        self.status_message = if ru {
                            "Xray-core удалён с сервера"
                        } else {
                            "Xray-core uninstalled from server"
                        }
                        .to_string();
                    }
                    Err(err) => {
                        self.status_message = format!("{}: {err}", s.status_error_prefix);
                    }
                }
                Task::none()
            }
            VpsMessage::RequestDelete(target) => {
                self.vps_panel.confirm_delete = Some(target);
                Task::none()
            }
            VpsMessage::CancelDelete => {
                self.vps_panel.confirm_delete = None;
                Task::none()
            }
            VpsMessage::ConfirmDelete(target) => {
                self.vps_panel.confirm_delete = None;
                match target {
                    DeleteTarget::Server(srv_id) => {
                        if let Some(srv) = self.data.vps_servers.iter().find(|v| v.id == srv_id) {
                            let host = srv.host.clone();
                            let port = srv.port;
                            let user = srv.username.clone();
                            tokio::spawn(async move {
                                invalidate_pooled_session(&host, port, &user).await;
                            });
                        }
                        self.data.vps_servers.retain(|v| v.id != srv_id);
                        self.vps_panel.clear_server_busy(srv_id);
                        if self.vps_panel.selected_server_id == Some(srv_id) {
                            self.vps_panel.selected_server_id =
                                self.data.vps_servers.first().map(|v| v.id);
                        }
                        self.save_data();
                        self.status_message = s.vps_deleted.to_string();
                        Task::none()
                    }
                    DeleteTarget::RemoteXray(srv_id) => {
                        let Some(srv) =
                            self.data.vps_servers.iter().find(|v| v.id == srv_id).cloned()
                        else {
                            return Task::none();
                        };
                        let ru = self.data.settings.language == Language::Russian;
                        let busy_msg = if ru {
                            "Удаление Xray с сервера..."
                        } else {
                            "Uninstalling Xray from server..."
                        };
                        self.vps_panel.set_server_busy(srv_id, Some(busy_msg.to_string()));
                        self.status_message = busy_msg.to_string();
                        Task::perform(
                            async move {
                                uninstall_xray_on_server(&srv)
                                    .await
                                    .map_err(|e| format!("{e:#}"))
                            },
                            move |res| Message::Vps(VpsMessage::XrayUninstalled(srv_id, res)),
                        )
                    }
                    DeleteTarget::Inbound(srv_id, ib_id) => {
                        let Some(mut srv_clone) =
                            self.data.vps_servers.iter().find(|v| v.id == srv_id).cloned()
                        else {
                            return Task::none();
                        };
                        srv_clone.inbounds.retain(|i| i.id != ib_id);
                        self.vps_panel.set_server_busy(srv_id, None);
                        Task::perform(
                            async move {
                                sync_server_config(&srv_clone)
                                    .await
                                    .map_err(|e| e.to_string())
                            },
                            move |res| Message::Vps(VpsMessage::ConfigSynced(srv_id, res)),
                        )
                    }
                    DeleteTarget::Client(srv_id, ib_id, cl_id) => {
                        let Some(mut srv_clone) =
                            self.data.vps_servers.iter().find(|v| v.id == srv_id).cloned()
                        else {
                            return Task::none();
                        };
                        if let Some(ib) = srv_clone.inbounds.iter_mut().find(|i| i.id == ib_id) {
                            ib.clients.retain(|c| c.id != cl_id);
                        }
                        self.vps_panel.set_server_busy(srv_id, None);
                        Task::perform(
                            async move {
                                sync_server_config(&srv_clone)
                                    .await
                                    .map_err(|e| e.to_string())
                            },
                            move |res| Message::Vps(VpsMessage::ConfigSynced(srv_id, res)),
                        )
                    }
                }
            }
            VpsMessage::RefreshStatus(srv_id) => {
                let Some(srv) = self.data.vps_servers.iter().find(|s| s.id == srv_id).cloned()
                else {
                    return Task::none();
                };
                self.vps_panel.set_server_busy(srv_id, None);
                Task::perform(
                    async move {
                        fetch_vps_status_and_stats(&srv)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    },
                    move |res| Message::Vps(VpsMessage::StatusFetched(srv_id, TrafficOutcome::Complete, res)),
                )
            }
            VpsMessage::StatusFetched(srv_id, traffic, res) => {
                self.vps_panel.clear_server_busy(srv_id);
                match res {
                    Ok((status, maybe_inbounds, fp)) => {
                        self.vps_panel.host_key_mismatch = None;
                        if let Some(srv) = self.data.vps_servers.iter_mut().find(|s| s.id == srv_id)
                        {
                            if srv.host_key_fingerprint.is_none() {
                                srv.host_key_fingerprint = fp;
                            }
                            srv.xray_installed = status.xray_installed;
                            srv.xray_version = status.xray_version.clone();
                            srv.os_info = status.os_name.clone();
                            srv.last_status = Some(status);
                            if let Some(remote_inbounds) = maybe_inbounds {
                                srv.inbounds = remote_inbounds;
                            }
                        }
                        self.save_data();
                        self.status_message = s.vps_status_updated.to_string();
                    }
                    Err(err) => {
                        if err.contains("HOST_KEY_MISMATCH:") {
                            self.vps_panel.host_key_mismatch = Some((srv_id, err.clone()));
                        }
                        self.status_message = format!("{}: {err}", s.vps_status_failed);
                    }
                }
                if traffic == TrafficOutcome::ApiUnavailable {
                    self.status_message.push_str(" · ");
                    self.status_message.push_str(s.vps_traffic_warning);
                }
                Task::none()
            }
            VpsMessage::TrustNewHostKey(srv_id) => {
                if let Some(srv) = self.data.vps_servers.iter_mut().find(|v| v.id == srv_id) {
                    srv.host_key_fingerprint = None;
                    let host = srv.host.clone();
                    let port = srv.port;
                    let user = srv.username.clone();
                    tokio::spawn(async move {
                        invalidate_pooled_session(&host, port, &user).await;
                    });
                }
                self.vps_panel.host_key_mismatch = None;
                self.save_data();
                self.handle_vps_message(VpsMessage::RefreshStatus(srv_id))
            }
            VpsMessage::ControlService(srv_id, action) => {
                let Some(srv) = self.data.vps_servers.iter().find(|s| s.id == srv_id).cloned()
                else {
                    return Task::none();
                };
                self.vps_panel.set_server_busy(srv_id, None);
                Task::perform(
                    async move {
                        control_xray_service(&srv, action)
                            .await
                            .map_err(|e| e.to_string())
                    },
                    move |res| Message::Vps(VpsMessage::ServiceControlled(srv_id, res)),
                )
            }
            VpsMessage::ServiceControlled(srv_id, res) => {
                self.vps_panel.clear_server_busy(srv_id);
                match res {
                    Ok(TrafficOutcome::Complete) => self.handle_vps_message(VpsMessage::RefreshStatus(srv_id)),
                    Ok(TrafficOutcome::ApiUnavailable) => {
                        self.status_message = s.vps_traffic_warning.to_string();
                        let Some(srv) = self.data.vps_servers.iter().find(|s| s.id == srv_id).cloned()
                        else {
                            return Task::none();
                        };
                        // Do not immediately retry the same unavailable statistics API.
                        self.vps_panel.set_server_busy(srv_id, None);
                        Task::perform(
                            async move {
                                fetch_vps_status(&srv).await
                                    .map(|status| (status, None, srv.host_key_fingerprint))
                                    .map_err(|e| format!("{e:#}"))
                            },
                            move |res| Message::Vps(VpsMessage::StatusFetched(srv_id, TrafficOutcome::ApiUnavailable, res)),
                        )
                    }
                    Err(err) => {
                        self.status_message = format!("{}: {err}", s.vps_config_sync_failed);
                        Task::none()
                    }
                }
            }
            VpsMessage::FetchLogs(srv_id) => {
                let Some(srv) = self.data.vps_servers.iter().find(|s| s.id == srv_id).cloned()
                else {
                    return Task::none();
                };
                self.vps_panel.set_server_busy(srv_id, None);
                Task::perform(
                    async move { fetch_xray_logs(&srv, 120).await.map_err(|e| e.to_string()) },
                    move |res| Message::Vps(VpsMessage::LogsFetched(srv_id, res)),
                )
            }
            VpsMessage::LogsFetched(srv_id, res) => {
                self.vps_panel.clear_server_busy(srv_id);
                match res {
                    Ok(logs) => {
                        self.vps_panel.remote_logs = Some(logs);
                        return operation::snap_to(
                            self.vps_panel.remote_logs_scroll_id.clone(),
                            scrollable::RelativeOffset::END,
                        );
                    }
                    Err(err) => self.status_message = format!("{}: {err}", s.status_error_prefix),
                }
                Task::none()
            }
            VpsMessage::CloseLogs => {
                self.vps_panel.remote_logs = None;
                Task::none()
            }
            VpsMessage::NewClientNameChanged(ib_id, v) => {
                self.vps_panel.new_client_names.insert(ib_id, v);
                Task::none()
            }
            VpsMessage::NewClientLimitChanged(ib_id, v) => {
                self.vps_panel.new_client_limits.insert(ib_id, v);
                Task::none()
            }
            VpsMessage::NewClientDaysChanged(ib_id, v) => {
                self.vps_panel.new_client_days.insert(ib_id, v);
                Task::none()
            }
            VpsMessage::AddClient(srv_id, ib_id) => {
                let name = self
                    .vps_panel
                    .new_client_names
                    .get(&ib_id)
                    .map(|n| n.trim().to_string())
                    .unwrap_or_default();
                if name.is_empty() {
                    return Task::none();
                }
                let limit_gb = self
                    .vps_panel
                    .new_client_limits
                    .get(&ib_id)
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .filter(|&g| g > 0);
                let expire_at = self
                    .vps_panel
                    .new_client_days
                    .get(&ib_id)
                    .and_then(|v| v.trim().parse::<i64>().ok())
                    .filter(|&d| d > 0)
                    .map(|d| Utc::now() + ChronoDuration::days(d));
                let Some(mut srv_clone) =
                    self.data.vps_servers.iter().find(|v| v.id == srv_id).cloned()
                else {
                    return Task::none();
                };
                if let Some(ib) = srv_clone.inbounds.iter_mut().find(|i| i.id == ib_id) {
                    let cred = match ib.protocol {
                        Protocol::Vless | Protocol::Vmess => Uuid::new_v4().to_string(),
                        Protocol::Trojan | Protocol::Shadowsocks => {
                            Uuid::new_v4().simple().to_string()[..16].to_string()
                        }
                    };
                    let flow = if ib.protocol == Protocol::Vless
                        && matches!(ib.transport, rsxray_core::models::Transport::Tcp { .. })
                        && ib.reality.is_some()
                    {
                        Some("xtls-rprx-vision".to_string())
                    } else {
                        None
                    };
                    ib.clients.push(ServerClient {
                        id: Uuid::new_v4(),
                        name,
                        credential: cred,
                        flow,
                        enabled: true,
                        limit_gb,
                        expire_at,
                        up_bytes: 0,
                        down_bytes: 0,
                        traffic_sample: None,
                    });
                }
                self.vps_panel.new_client_names.remove(&ib_id);
                self.vps_panel.new_client_limits.remove(&ib_id);
                self.vps_panel.new_client_days.remove(&ib_id);
                self.vps_panel.set_server_busy(
                    srv_id,
                    Some(
                        if ru {
                            "Синхронизация конфигурации с VPS..."
                        } else {
                            "Syncing config with VPS..."
                        }
                        .to_string(),
                    ),
                );
                Task::perform(
                    async move {
                        sync_server_config(&srv_clone)
                            .await
                            .map_err(|e| e.to_string())
                    },
                    move |res| Message::Vps(VpsMessage::ConfigSynced(srv_id, res)),
                )
            }
            VpsMessage::ToggleClientEnabled(srv_id, ib_id, cl_id) => {
                let Some(mut srv_clone) =
                    self.data.vps_servers.iter().find(|v| v.id == srv_id).cloned()
                else {
                    return Task::none();
                };
                if let Some(ib) = srv_clone.inbounds.iter_mut().find(|i| i.id == ib_id) {
                    if let Some(cl) = ib.clients.iter_mut().find(|c| c.id == cl_id) {
                        cl.enabled = !cl.enabled;
                    }
                }
                self.vps_panel.set_server_busy(srv_id, None);
                Task::perform(
                    async move {
                        sync_server_config(&srv_clone)
                            .await
                            .map_err(|e| e.to_string())
                    },
                    move |res| Message::Vps(VpsMessage::ConfigSynced(srv_id, res)),
                )
            }
            VpsMessage::ConfigSynced(srv_id, res) => {
                self.vps_panel.clear_server_busy(srv_id);
                match res {
                    Ok(updated_inbounds) => {
                        if let Some(srv) = self.data.vps_servers.iter_mut().find(|v| v.id == srv_id)
                        {
                            srv.inbounds = updated_inbounds;
                        }
                        self.save_data();
                        self.status_message = s.vps_config_synced.to_string();
                        return self.handle_vps_message(VpsMessage::RefreshStatus(srv_id));
                    }
                    Err(err) => {
                        if err.contains("HOST_KEY_MISMATCH:") {
                            self.vps_panel.host_key_mismatch = Some((srv_id, err.clone()));
                        }
                        self.status_message = format!("{}: {err}", s.vps_config_sync_failed);
                    }
                }
                Task::none()
            }
            VpsMessage::CopyClientUri(uri) => {
                if let Ok(mut cb) = arboard::Clipboard::new() {
                    let _ = cb.set_text(uri);
                    self.status_message = s.vps_uri_copied.to_string();
                }
                Task::none()
            }
            VpsMessage::ToggleClientConnection {
                client_id,
                uri,
                node,
            } => {
                if self
                    .vps_panel
                    .connection_preview
                    .as_ref()
                    .is_some_and(|p| p.client_id == client_id)
                {
                    self.vps_panel.connection_preview = None;
                } else if let Some(qr_svg) = VpsPanelState::generate_qr_svg(&uri) {
                    self.vps_panel.connection_preview = Some(ClientConnectionPreview {
                        client_id,
                        uri,
                        node,
                        qr_svg,
                    });
                }
                Task::none()
            }
            VpsMessage::CloseConnectionPreview => {
                self.vps_panel.connection_preview = None;
                Task::none()
            }
            VpsMessage::AddClientToLocal(node) => {
                let already_exists = self.data.nodes.iter().any(|n| {
                    n.server == node.server
                        && n.port == node.port
                        && n.credential == node.credential
                });
                if already_exists {
                    self.status_message = s.vps_client_exists.to_string();
                } else {
                    self.data.nodes.push(node);
                    self.save_data();
                    self.status_message = s.vps_client_added.to_string();
                }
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

        fn build_tray_stream() -> std::pin::Pin<Box<dyn iced::futures::Stream<Item = Message> + Send>>
        {
            Box::pin(iced::stream::channel(
                64,
                |mut output: iced::futures::channel::mpsc::Sender<Message>| async move {
                    let tray_rx = TrayIconEvent::receiver();
                    let menu_rx = MenuEvent::receiver();
                    loop {
                        while let Ok(ev) = tray_rx.try_recv() {
                            let _ = output.try_send(Message::TrayClicked(ev));
                        }
                        while let Ok(ev) = menu_rx.try_recv() {
                            let _ = output.try_send(Message::TrayMenuClicked(ev));
                        }
                        tokio::time::sleep(Duration::from_millis(60)).await;
                    }
                },
            ))
        }

        #[cfg(not(windows))]
        fn build_activation_stream(
        ) -> std::pin::Pin<Box<dyn iced::futures::Stream<Item = Message> + Send>> {
            Box::pin(iced::stream::channel(
                16,
                |mut output: iced::futures::channel::mpsc::Sender<Message>| async move {
                    if let Some(mut rx) = single_instance::take_activation_rx() {
                        while rx.recv().await.is_some() {
                            let _ = output.try_send(Message::RestoreOldestWindow);
                        }
                    }
                    std::future::pending::<()>().await;
                },
            ))
        }

        let mut subs = vec![
            Subscription::run_with(LogRxHandle(self.log_rx.clone()), build_log_stream),
            Subscription::run(build_tray_stream),
            #[cfg(not(windows))]
            Subscription::run(build_activation_stream),
            iced::window::open_events().map(|_| Message::WindowOpened),
            iced::window::close_requests().map(Message::WindowCloseRequested),
        ];

        #[cfg(target_os = "macos")]
        subs.push(iced::event::listen_with(|event, _, _| {
            if let iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                key: iced::keyboard::Key::Character(key), modifiers, ..
            }) = event {
                if modifiers.command() && key.eq_ignore_ascii_case("q") {
                    return Some(Message::QuitApp);
                }
            }
            None
        }));

        #[cfg(target_os = "macos")]
        if self.data.settings.connection_mode == ConnectionMode::SystemProxy {
            subs.push(iced::time::every(Duration::from_secs(3)).map(|_| Message::RefreshMacosNetwork));
        }

        if self.active_mode.is_some() {
            subs.push(iced::time::every(Duration::from_secs(1)).map(|_| Message::TelemetryTick));
        }

        if self.data.settings.ping_interval_secs > 0 && !self.data.nodes.is_empty() {
            subs.push(
                iced::time::every(Duration::from_secs(self.data.settings.ping_interval_secs))
                    .map(|_| Message::PingAll),
            );
        }

        if self.data.settings.auto_check_app_updates && !self.updates.checking {
            subs.push(
                iced::time::every(Duration::from_secs(3600))
                    .map(|_| Message::Updates(updates::Action::Automatic)),
            );
        }
        if self.updates.waiting_for_limit() {
            subs.push(
                iced::time::every(Duration::from_secs(1))
                    .map(|_| Message::Updates(updates::Action::Refresh)),
            );
        }
        Subscription::batch(subs)
    }

    fn view(&self) -> Element<'_, Message> {
        let sidebar = self.view_sidebar();
        let content = if self.updates.visible {
            self.view_updates()
        } else {
            match self.tab {
                Tab::Dashboard => self.view_dashboard(),
                Tab::Cores => self.view_cores(),
                Tab::VpsPanel => self
                    .vps_panel
                    .view(&self.data.vps_servers, self.data.settings.language)
                    .map(Message::Vps),
                Tab::Logs => self.view_logs(),
            }
        };

        let body = row![
            sidebar,
            container(content)
                .width(Length::Fill)
                .height(Length::Fill)
                .padding(18)
        ]
        .height(Length::Fill);

        let status_single_line = self
            .status_message
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join(" ");

        let s = i18n::tr(self.data.settings.language);
        let status_bar = container(
            row![
                text(match self.active_mode {
                    Some(mode) => format!("{} · {}", s.status_connected,
                        i18n::connection_mode_label(self.data.settings.language, mode)),
                    None => s.status_disconnected.to_string(),
                })
                .size(12)
                .color(if self.active_mode.is_some() {
                    Color::from_rgb(0.25, 0.85, 0.45)
                } else {
                    Color::from_rgb(0.6, 0.6, 0.65)
                }),
                Space::new().width(8),
                container(
                    text(status_single_line)
                        .size(12)
                        .wrapping(text::Wrapping::None)
                )
                .width(Length::Fill)
                .clip(true),
                text(format!(
                    "SOCKS5: {} • HTTP: {}",
                    self.data.settings.socks_port, self.data.settings.http_port
                ))
                .size(11)
                .color(Color::from_rgb(0.55, 0.58, 0.65)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([7, 14])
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
        let nav_btn = |icon_bytes: &'static [u8], label: &'static str, tab: Tab| {
            let active = !self.updates.visible && self.tab == tab;
            let icon_color = if active {
                Color::WHITE
            } else {
                Color::from_rgb(0.62, 0.67, 0.76)
            };
            button(
                row![
                    icons::render(icon_bytes, 16.0, icon_color),
                    text(label).size(15),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([10, 12])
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
                text(s.app_subtitle)
                    .size(12)
                    .color(Color::from_rgb(0.5, 0.55, 0.65)),
                Space::new().height(20),
                nav_btn(icons::ICON_HOME, s.nav_dashboard, Tab::Dashboard),
                nav_btn(icons::ICON_SERVER, s.nav_vps, Tab::VpsPanel),
                nav_btn(icons::ICON_CPU, s.nav_cores, Tab::Cores),
                nav_btn(icons::ICON_TERMINAL, s.nav_logs, Tab::Logs),
                Space::new().height(Length::Fill),
                pick_list(
                    vec![Language::Russian, Language::English],
                    Some(self.data.settings.language),
                    Message::SelectLanguage,
                )
                .width(Length::Fill),
                self.update_button(),
            ]
            .spacing(8),
        )
        .width(168)
        .height(Length::Fill)
        .padding(14)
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
        let lang = self.data.settings.language;
        let s = i18n::tr(lang);
        let active_node = self
            .data
            .settings
            .active_node_id
            .and_then(|id| self.data.nodes.iter().find(|n| n.id == id));

        let node_card = match active_node {
            Some(node) => column![
                text(&node.name).size(17),
                text(format!("{} • {}:{}", node.protocol, node.server, node.port))
                    .size(12)
                    .color(Color::from_rgb(0.6, 0.65, 0.72)),
            ],
            None => column![
                text(s.no_server_selected).size(17),
                text(s.go_to_servers_hint)
                    .size(12)
                    .color(Color::from_rgb(0.6, 0.65, 0.72)),
            ],
        };

        let connect_label = if self.is_busy {
            s.btn_working
        } else if self.active_mode.is_some() {
            s.btn_disconnect
        } else if self.connect_after_routing {
            s.btn_cancel_connect
        } else {
            s.btn_connect
        };

        let core_versions: Vec<String> = self
            .installed_cores
            .iter()
            .map(|c| c.version.clone())
            .collect();

        let routing_modes = vec![
            i18n::routing_label(lang, RoutingMode::GlobalProxy).to_string(),
            i18n::routing_label(lang, RoutingMode::BypassLanAndRu).to_string(),
            i18n::routing_label(lang, RoutingMode::AllowDomains).to_string(),
        ];
        let active_routing_label =
            i18n::routing_label(lang, self.data.settings.routing_mode).to_string();

        let conn_modes: Vec<_> = MODES.iter()
            .map(|&mode| i18n::connection_mode_label(lang, mode).to_string())
            .collect();
        let active_conn_label =
            i18n::connection_mode_label(lang, self.data.settings.connection_mode).to_string();

        let session_str = match self.connected_at {
            Some(t) => {
                let sec = t.elapsed().as_secs();
                format!("{:02}:{:02}:{:02}", sec / 3600, (sec % 3600) / 60, sec % 60)
            }
            None => "00:00:00".to_string(),
        };

        let speed_str = format!(
            "↑ {}  ↓ {}",
            format_speed(self.speed_bps.0),
            format_speed(self.speed_bps.1)
        );

        let url_test_str = self
            .url_latency_ms
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "—".to_string());

        let inline_telemetry: Element<'_, Message> = if self.active_mode.is_some() {
            row![
                text(session_str)
                    .size(13)
                    .color(Color::from_rgb(0.75, 0.80, 0.88)),
                text(speed_str)
                    .size(13)
                    .color(Color::from_rgb(0.75, 0.80, 0.88)),
                text(url_test_str)
                    .size(13)
                    .color(Color::from_rgb(0.45, 0.85, 0.55)),
                icon_tooltip(
                    button(icons::render(
                        icons::ICON_ACTIVITY,
                        14.0,
                        Color::from_rgb(0.86, 0.90, 0.96),
                    ))
                    .style(dark_surface_button)
                    .padding([6, 9])
                    .on_press(Message::RunUrlTest),
                    s.btn_url_test,
                ),
            ]
            .spacing(12)
            .align_y(Alignment::Center)
            .into()
        } else {
            Space::new().width(0).into()
        };

        let needs_admin_for_tun = cfg!(windows) && self.data.settings.connection_mode == ConnectionMode::Tun
            && !self.is_elevated
            && !self.service_running
            && self.active_mode.is_none();

        let primary_action_btn: Element<'_, Message> = if needs_admin_for_tun {
            button(
                row![
                    icons::render(icons::ICON_SHIELD_ALERT, 16.0, Color::WHITE),
                    text(s.btn_restart_admin).size(14),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding([10, 18])
            .style(button::danger)
            .on_press(Message::RestartAsAdmin)
            .into()
        } else {
            button(
                row![
                    icons::render(icons::ICON_POWER, 16.0, Color::WHITE),
                    text(connect_label).size(14),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding([10, 20])
            .style(move |theme, status| {
                if self.active_mode.is_some() {
                    button::danger(theme, status)
                } else {
                    button::primary(theme, status)
                }
            })
            .on_press(Message::ToggleConnect)
            .into()
        };

        let admin_banner: Element<'_, Message> = if needs_admin_for_tun {
            container(
                column![
                    row![
                        icons::render(
                            icons::ICON_SHIELD_ALERT,
                            18.0,
                            Color::from_rgb(0.98, 0.72, 0.25),
                        ),
                        column![
                            text(s.tun_admin_banner_title)
                                .size(12)
                                .color(Color::from_rgb(0.98, 0.85, 0.55)),
                            text(s.tun_admin_banner_desc)
                                .size(11)
                                .color(Color::from_rgb(0.76, 0.78, 0.84)),
                        ]
                        .spacing(2)
                        .width(Length::Fill),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                    row![
                        button(text(s.btn_install_service).size(12))
                            .padding([6, 12])
                            .style(button::primary)
                            .on_press_maybe(if self.is_service_busy {
                                None
                            } else {
                                Some(Message::InstallService)
                            }),
                        button(text(s.btn_switch_system_proxy).size(12))
                            .padding([6, 10])
                            .style(dark_surface_button)
                            .on_press(Message::SelectConnectionMode(ConnectionMode::SystemProxy)),
                    ]
                    .spacing(8)
                    .wrap(),
                ]
                .spacing(10),
            )
            .padding([12, 14])
            .width(Length::Fill)
            .style(|_| container::Style {
                background: Some(Background::Color(Color::from_rgb(0.20, 0.14, 0.10))),
                border: Border {
                    color: Color::from_rgb(0.65, 0.42, 0.16),
                    width: 1.0,
                    radius: 8.0.into(),
                },
                ..Default::default()
            })
            .into()
        } else {
            Space::new().height(0).into()
        };

        let controls_row = row![
            column![
                text(s.label_connection_mode)
                    .size(11)
                    .color(Color::from_rgb(0.55, 0.60, 0.68)),
                row![
                    if self.is_busy {
                        Element::from(container(text(active_conn_label)).width(220).padding(5))
                    } else {
                        Element::from(pick_list(conn_modes, Some(active_conn_label), move |label| {
                            let mode = MODES.iter().copied()
                                .find(|&mode| i18n::connection_mode_label(lang, mode) == label)
                                .expect("selection comes from available modes");
                            Message::SelectConnectionMode(mode)
                        }).width(220))
                    },
                    tooltip(
                        container(icons::render(
                            icons::ICON_HELP,
                            14.0,
                            Color::from_rgb(0.70, 0.75, 0.84),
                        ))
                        .width(28)
                        .height(28)
                        .align_x(Alignment::Center)
                        .align_y(Alignment::Center)
                        .style(|_| container::Style {
                            background: Some(Background::Color(Color::from_rgb(0.16, 0.19, 0.25))),
                            border: Border {
                                color: Color::from_rgb(0.24, 0.28, 0.36),
                                width: 1.0,
                                radius: 6.0.into(),
                            },
                            ..Default::default()
                        }),
                        container(text(if cfg!(windows) { s.help_connection_modes.to_owned() } else {
                            let prefix = match lang {
                                Language::Russian => "Локальные порты настраиваются в приложении. Системный прокси меняет HTTP и HTTPS активной сети. TUN требует подписанного расширения VPN.",
                                Language::English => "Configure local ports in your app. System proxy changes HTTP and HTTPS for the current network. TUN requires a signed VPN extension.",
                            };
                            format!("{prefix}\nSOCKS5 127.0.0.1:{}\nHTTP 127.0.0.1:{}", self.data.settings.socks_port, self.data.settings.http_port)
                        }).size(12).width(320))
                            .padding(10)
                            .style(|_| container::Style {
                                background: Some(Background::Color(Color::from_rgb(0.09, 0.11, 0.15))),
                                border: Border {
                                    color: Color::from_rgb(0.26, 0.32, 0.42),
                                    width: 1.0,
                                    radius: 6.0.into(),
                                },
                                ..Default::default()
                            }),
                        tooltip::Position::Bottom,
                    ),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            ]
            .spacing(4),
            column![
                text(s.label_routing_mode)
                    .size(11)
                    .color(Color::from_rgb(0.55, 0.60, 0.68)),
                pick_list(routing_modes, Some(active_routing_label), move |label| {
                    let mode = if label == i18n::routing_label(lang, RoutingMode::GlobalProxy) {
                        RoutingMode::GlobalProxy
                    } else if label == i18n::routing_label(lang, RoutingMode::BypassLanAndRu) {
                        RoutingMode::BypassLanAndRu
                    } else {
                        RoutingMode::AllowDomains
                    };
                    Message::SelectRoutingMode(mode)
                })
                .width(205),
            ]
            .spacing(4),
            column![
                text(s.label_active_core)
                    .size(11)
                    .color(Color::from_rgb(0.55, 0.60, 0.68)),
                pick_list(
                    core_versions,
                    self.data.settings.active_core_version.clone(),
                    Message::SelectCoreVersion,
                )
                .placeholder(s.placeholder_no_core)
                .width(135),
            ]
            .spacing(4),
            if self.data.settings.connection_mode == ConnectionMode::Tun && self.service_running {
                Element::from(
                    row![
                        container(
                            row![
                                container(Space::new().width(6).height(6)).style(|_| {
                                    container::Style {
                                        background: Some(Background::Color(Color::from_rgb(
                                            0.35, 0.85, 0.52,
                                        ))),
                                        border: Border {
                                            radius: 3.0.into(),
                                            ..Default::default()
                                        },
                                        ..Default::default()
                                    }
                                }),
                                text(s.service_active_badge)
                                    .size(12)
                                    .color(Color::from_rgb(0.78, 0.86, 0.80)),
                            ]
                            .spacing(6)
                            .align_y(Alignment::Center),
                        )
                        .padding([6, 10])
                        .style(|_| container::Style {
                            background: Some(Background::Color(Color::from_rgb(0.13, 0.16, 0.18))),
                            border: Border {
                                color: Color::from_rgb(0.22, 0.34, 0.28),
                                width: 1.0,
                                radius: 6.0.into(),
                            },
                            ..Default::default()
                        }),
                        icon_tooltip(
                            button(icons::render(
                                icons::ICON_TRASH,
                                14.0,
                                Color::from_rgb(0.72, 0.76, 0.84),
                            ))
                            .padding([6, 8])
                            .style(subtle_danger_button)
                            .on_press_maybe(if self.is_service_busy || self.active_mode.is_some() {
                                None
                            } else {
                                Some(Message::UninstallService)
                            }),
                            s.btn_uninstall_service,
                        ),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
            } else {
                Element::from(Space::new().width(0))
            },
        ]
        .spacing(18)
        .align_y(Alignment::End)
        .wrap();

        let card_divider = container(Space::new().height(1))
            .width(Length::Fill)
            .style(|_| container::Style {
                background: Some(Background::Color(Color::from_rgb(0.19, 0.22, 0.28))),
                ..Default::default()
            });

        let top_card = container(
            column![
                row![
                    node_card.spacing(3),
                    inline_telemetry,
                    primary_action_btn,
                ]
                .spacing(14)
                .align_y(Alignment::Center)
                .wrap(),
                card_divider,
                controls_row,
            ]
            .spacing(14),
        )
        .padding([18, 20])
        .width(Length::Fill)
        .style(|_| container::Style {
            background: Some(Background::Color(Color::from_rgb(0.13, 0.14, 0.18))),
            border: Border {
                color: Color::from_rgb(0.22, 0.25, 0.30),
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        });

        let mut root_col = column![top_card].spacing(14).width(Length::Fill);
        #[cfg(target_os = "macos")]
        if self.active_mode.is_none() && !self.is_busy && rsxray_core::macos::recovery_pending(self.storage.data_dir()) {
            root_col = root_col.push(button(text(if lang == Language::Russian {
                "Повторить восстановление системного прокси"
            } else { "Retry system proxy recovery" })).on_press(Message::RetryRecovery));
        }
        #[cfg(target_os = "macos")]
        if self.data.settings.connection_mode == ConnectionMode::SystemProxy {
            let label = if self.macos_network_name.is_empty() {
                format!("HTTP / HTTPS · 127.0.0.1:{}", self.data.settings.http_port)
            } else {
                format!("HTTP / HTTPS · {} · 127.0.0.1:{}", self.macos_network_name, self.data.settings.http_port)
            };
            root_col = root_col.push(text(label).size(12));
        }
        if self.data.settings.connection_mode == ConnectionMode::LocalOnly {
            let endpoint = |name: &str, port| {
                button(text(format!("{name} 127.0.0.1:{port}")).size(12))
                    .style(dark_surface_button).on_press(Message::CopyEndpoint(port))
            };
            root_col = root_col.push(row![
                text(if lang == Language::Russian { "Скопировать адрес" } else { "Copy address" }).size(12),
                endpoint("SOCKS5", self.data.settings.socks_port),
                endpoint("HTTP", self.data.settings.http_port),
            ].spacing(8).align_y(Alignment::Center));
        }
        if needs_admin_for_tun {
            root_col = root_col.push(admin_banner);
        }
        if self.data.settings.routing_mode == RoutingMode::AllowDomains {
            let stats_text = if self.routing.loading() {
                text(s.allow_domains_syncing)
                    .size(12)
                    .color(Color::from_rgb(0.60, 0.72, 0.98))
            } else if self.routing_failed {
                text(s.allow_domains_failed)
                    .size(12)
                    .color(Color::from_rgb(0.95, 0.55, 0.28))
            } else if self.allow_domains_stats.domain_count == 0
                && self.allow_domains_stats.ip_count == 0
            {
                text(s.allow_domains_empty)
                    .size(12)
                    .color(Color::from_rgb(0.95, 0.72, 0.28))
            } else {
                text(format!(
                    "{} dom • {} IP",
                    self.allow_domains_stats.domain_count, self.allow_domains_stats.ip_count
                ))
                .size(12)
                .color(Color::from_rgb(0.55, 0.78, 0.62))
            };

            let mut chips = row![].spacing(8);
            for preset in ALLOW_DOMAINS_PRESETS {
                let selected = self
                    .data
                    .settings
                    .allow_domains_lists
                    .iter()
                    .any(|p| p == preset.path);
                let label = match lang {
                    Language::Russian => preset.label_ru,
                    Language::English => preset.label_en,
                };
                let chip_btn = button(text(label).size(12).color(if selected {
                    Color::WHITE
                } else {
                    Color::from_rgb(0.70, 0.74, 0.82)
                }))
                .padding([5, 10])
                .style(move |_, _| button::Style {
                    background: Some(Background::Color(if selected {
                        Color::from_rgb(0.20, 0.30, 0.52)
                    } else {
                        Color::from_rgb(0.16, 0.18, 0.23)
                    })),
                    border: Border {
                        color: if selected {
                            Color::from_rgb(0.38, 0.54, 0.92)
                        } else {
                            Color::from_rgb(0.25, 0.28, 0.35)
                        },
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    text_color: Color::WHITE,
                    ..Default::default()
                })
                .on_press(Message::ToggleAllowDomainsList(preset.path.to_string()));
                chips = chips.push(chip_btn);
            }

            let custom_input_row = row![
                text_input(s.custom_list_placeholder, &self.custom_rule_input)
                    .on_input(Message::CustomRuleInputChanged)
                    .on_submit(Message::AddCustomRule)
                    .padding([6, 10])
                    .size(12)
                    .width(Length::Fill),
                icon_tooltip(
                    button(icons::render(icons::ICON_PLUS, 15.0, Color::WHITE))
                        .padding([6, 10])
                        .style(button::primary)
                        .on_press(Message::AddCustomRule),
                    s.btn_add_rule,
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            let mut card_col = column![
                row![
                    text(s.label_allow_domains_lists)
                        .size(13)
                        .color(Color::from_rgb(0.86, 0.89, 0.95)),
                    row![
                        stats_text,
                        icon_tooltip(
                            button(icons::render(
                                icons::ICON_REFRESH,
                                15.0,
                                Color::from_rgb(0.82, 0.86, 0.94),
                            ))
                            .padding([6, 8])
                            .style(dark_surface_button)
                            .on_press_maybe(if self.routing.loading() {
                                None
                            } else {
                                Some(Message::SyncAllowDomainsLists)
                            }),
                            s.btn_sync_allow_domains,
                        ),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                ]
                .spacing(10)
                .align_y(Alignment::Center)
                .wrap(),
                chips.wrap(),
                custom_input_row,
            ]
            .spacing(10);

            if !self.data.settings.custom_allow_domains.is_empty() {
                let mut custom_chips = row![].spacing(6);
                for entry in &self.data.settings.custom_allow_domains {
                    let chip = button(
                        row![
                            text(entry).size(11).color(Color::from_rgb(0.88, 0.92, 0.98)),
                            text("×").size(12).color(Color::from_rgb(0.65, 0.70, 0.78)),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    )
                    .padding([4, 9])
                    .style(|_, _| button::Style {
                        background: Some(Background::Color(Color::from_rgb(0.16, 0.22, 0.28))),
                        border: Border {
                            color: Color::from_rgb(0.28, 0.42, 0.56),
                            width: 1.0,
                            radius: 6.0.into(),
                        },
                        text_color: Color::WHITE,
                        ..Default::default()
                    })
                    .on_press(Message::RemoveCustomRule(entry.clone()));
                    custom_chips = custom_chips.push(chip);
                }
                card_col = card_col.push(custom_chips.wrap());
            }

            let allow_domains_card = container(card_col)
            .padding([14, 18])
            .width(Length::Fill)
            .style(|_| container::Style {
                background: Some(Background::Color(Color::from_rgb(0.12, 0.14, 0.18))),
                border: Border {
                    color: Color::from_rgb(0.22, 0.26, 0.34),
                    width: 1.0,
                    radius: 8.0.into(),
                },
                ..Default::default()
            });

            root_col = root_col.push(allow_domains_card);
        }
        root_col = root_col.push(self.view_profiles_section());

        scrollable(
            root_col.padding(iced::Padding {
                top: 0.0,
                right: 16.0,
                bottom: 0.0,
                left: 0.0,
            }),
        )
        .direction(scrollable::Direction::Vertical(
            scrollable::Scrollbar::new().width(6).scroller_width(6),
        ))
        .height(Length::Fill)
        .into()
    }

    fn view_profiles_section(&self) -> Element<'_, Message> {
        let s = i18n::tr(self.data.settings.language);
        let ping_label = |secs: u64| -> String {
            if secs == 0 {
                s.ping_off.to_string()
            } else {
                format!("{secs} {}", s.ping_sec_suffix)
            }
        };
        let ping_options: Vec<String> = [0u64, 15, 30, 60, 120]
            .into_iter()
            .map(&ping_label)
            .collect();
        let active_ping_label = ping_label(self.data.settings.ping_interval_secs);

        let import_bar = column![
            row![
                text(if self.data.settings.language == Language::Russian {
                    "Профили"
                } else {
                    "Profiles"
                })
                .size(18)
                .width(Length::Fill),
                icon_tooltip(
                    button(icons::render(
                        icons::ICON_ACTIVITY,
                        15.0,
                        Color::from_rgb(0.86, 0.90, 0.96),
                    ))
                    .style(dark_surface_button)
                    .padding([7, 10])
                    .on_press(Message::PingAll),
                    s.btn_ping_all,
                ),
                pick_list(ping_options, Some(active_ping_label), move |label| {
                    let secs = label
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse::<u64>().ok())
                        .unwrap_or(0);
                    Message::SelectPingInterval(secs)
                })
                .width(84),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                text_input(s.import_placeholder, &self.import_input)
                    .on_input(Message::ImportInputChanged)
                    .on_submit(Message::ImportFromInput)
                    .padding(9)
                    .width(Length::Fill),
                button(
                    row![
                        icons::render(icons::ICON_PLUS, 14.0, Color::WHITE),
                        text(s.btn_import).size(13),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding([9, 14])
                .on_press(Message::ImportFromInput),
                icon_tooltip(
                    button(icons::render(
                        icons::ICON_CLIPBOARD,
                        15.0,
                        Color::from_rgb(0.86, 0.90, 0.96),
                    ))
                    .style(dark_surface_button)
                    .padding([9, 11])
                    .on_press(Message::PasteAndImport),
                    s.btn_paste_import,
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(10);

        let mut groups: Vec<Element<'_, Message>> = Vec::new();

        for sub in &self.data.subscriptions {
            let sub_nodes: Vec<Element<'_, Message>> = self
                .data
                .nodes
                .iter()
                .filter(|n| n.subscription_id == Some(sub.id))
                .map(|n| self.view_node_card(n))
                .collect();
            let count = sub_nodes.len();
            let meta = format_sub_meta(sub, count, self.data.settings.language);
            let is_collapsed = self.collapsed_subs.contains(&sub.id);

            let header = row![
                button(icons::render(
                    if is_collapsed {
                        icons::ICON_CHEVRON_RIGHT
                    } else {
                        icons::ICON_CHEVRON_DOWN
                    },
                    16.0,
                    Color::from_rgb(0.75, 0.80, 0.88),
                ))
                .style(button::text)
                .padding([4, 6])
                .on_press(Message::ToggleSubCollapse(sub.id)),
                column![
                    text(&sub.name).size(15),
                    text(meta)
                        .size(12)
                        .color(Color::from_rgb(0.58, 0.64, 0.72)),
                ]
                .spacing(2)
                .width(Length::Fill),
                icon_tooltip(
                    button(icons::render(
                        icons::ICON_EXTERNAL_LINK,
                        15.0,
                        Color::from_rgb(0.75, 0.80, 0.88),
                    ))
                    .style(subtle_icon_button)
                    .padding([7, 8])
                    .on_press(Message::OpenSubscriptionUrl(sub.id)),
                    s.btn_open_sub,
                ),
                icon_tooltip(
                    button(icons::render(
                        icons::ICON_REFRESH,
                        15.0,
                        Color::from_rgb(0.75, 0.80, 0.88),
                    ))
                    .style(subtle_icon_button)
                    .padding([7, 8])
                    .on_press(Message::UpdateSubscription(sub.id)),
                    s.btn_update_sub,
                ),
                icon_tooltip(
                    button(icons::render(
                        icons::ICON_TRASH,
                        15.0,
                        Color::from_rgb(0.70, 0.74, 0.80),
                    ))
                    .style(subtle_danger_button)
                    .padding([7, 8])
                    .on_press(Message::DeleteSubscription(sub.id)),
                    s.btn_delete,
                ),
            ]
            .spacing(6)
            .align_y(Alignment::Center);

            let divider = container(Space::new().height(1))
                .width(Length::Fill)
                .style(|_| container::Style {
                    background: Some(Background::Color(Color::from_rgb(0.18, 0.21, 0.27))),
                    ..Default::default()
                });

            let block_content: Element<'_, Message> = if is_collapsed || sub_nodes.is_empty() {
                column![header].into()
            } else {
                column![header, divider, column(sub_nodes).spacing(6)]
                    .spacing(10)
                    .into()
            };

            groups.push(
                container(block_content)
                    .padding(12)
                    .width(Length::Fill)
                    .style(|_| container::Style {
                        background: Some(Background::Color(Color::from_rgb(0.10, 0.12, 0.16))),
                        border: Border {
                            color: Color::from_rgb(0.20, 0.25, 0.33),
                            width: 1.0,
                            radius: 8.0.into(),
                        },
                        ..Default::default()
                    })
                    .into(),
            );
        }

        let manual_nodes: Vec<Element<'_, Message>> = self
            .data
            .nodes
            .iter()
            .filter(|n| {
                n.subscription_id.is_none()
                    || !self
                        .data
                        .subscriptions
                        .iter()
                        .any(|sub| Some(sub.id) == n.subscription_id)
            })
            .map(|n| self.view_node_card(n))
            .collect();

        if !manual_nodes.is_empty() {
            let manual_count = manual_nodes.len();
            let header = row![
                button(icons::render(
                    if self.collapsed_manual {
                        icons::ICON_CHEVRON_RIGHT
                    } else {
                        icons::ICON_CHEVRON_DOWN
                    },
                    16.0,
                    Color::from_rgb(0.75, 0.80, 0.88),
                ))
                .style(button::text)
                .padding([4, 6])
                .on_press(Message::ToggleManualCollapse),
                text(format!("{} ({manual_count})", s.label_manual_servers))
                    .size(15)
                    .width(Length::Fill),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            let block_content: Element<'_, Message> = if self.collapsed_manual {
                column![header].into()
            } else {
                column![header, column(manual_nodes).spacing(6)]
                    .spacing(10)
                    .into()
            };

            groups.push(
                container(block_content)
                    .padding(12)
                    .width(Length::Fill)
                    .style(|_| container::Style {
                        background: Some(Background::Color(Color::from_rgb(0.10, 0.12, 0.16))),
                        border: Border {
                            color: Color::from_rgb(0.20, 0.24, 0.30),
                            width: 1.0,
                            radius: 8.0.into(),
                        },
                        ..Default::default()
                    })
                    .into(),
            );
        }

        let servers_body: Element<'_, Message> = if groups.is_empty() {
            container(
                text(s.empty_servers)
                    .size(14)
                    .color(Color::from_rgb(0.55, 0.58, 0.65)),
            )
            .padding(24)
            .width(Length::Fill)
            .into()
        } else {
            column(groups).spacing(12).width(Length::Fill).into()
        };

        column![import_bar, servers_body]
            .spacing(12)
            .width(Length::Fill)
            .into()
    }

    fn view_node_card<'a>(&'a self, node: &'a ProxyNode) -> Element<'a, Message> {
        let s = i18n::tr(self.data.settings.language);
        let is_active = self.data.settings.active_node_id == Some(node.id);
        let latency_str = node
            .latency_ms
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "—".to_string());
        let latency_color = match node.latency_ms {
            Some(ms) if ms < 120 => Color::from_rgb(0.35, 0.83, 0.51),
            Some(ms) if ms < 280 => Color::from_rgb(0.95, 0.75, 0.30),
            Some(_) => Color::from_rgb(0.92, 0.38, 0.38),
            None => Color::from_rgb(0.50, 0.54, 0.62),
        };

        let active_dot: Element<'_, Message> = if is_active {
            text("●")
                .size(11)
                .color(Color::from_rgb(0.35, 0.83, 0.51))
                .into()
        } else {
            Space::new().width(10).into()
        };

        let protocol_badge = container(
            text(node.protocol.to_string())
                .size(10)
                .color(Color::from_rgb(0.68, 0.74, 0.84)),
        )
        .padding([2, 6])
        .style(|_| container::Style {
            background: Some(Background::Color(Color::from_rgb(0.17, 0.19, 0.24))),
            border: Border {
                color: Color::from_rgb(0.24, 0.27, 0.34),
                width: 1.0,
                radius: 4.0.into(),
            },
            ..Default::default()
        });

        let info_button = button(
            container(
                row![
                    active_dot,
                    column![
                        text(&node.name).size(14),
                        row![
                            text(format!("{}:{}", node.server, node.port))
                                .size(12)
                                .color(Color::from_rgb(0.56, 0.61, 0.69)),
                            protocol_badge,
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(3)
                    .width(Length::Fill),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .clip(true),
        )
        .style(|theme, status| {
            let mut st = button::text(theme, status);
            st.text_color = Color::from_rgb(0.92, 0.94, 0.97);
            st
        })
        .padding([4, 6])
        .width(Length::Fill)
        .on_press(Message::SelectNode(node.id));

        container(
            row![
                info_button,
                text(latency_str).size(13).color(latency_color),
                icon_tooltip(
                    button(icons::render(
                        icons::ICON_ACTIVITY,
                        15.0,
                        Color::from_rgb(0.75, 0.80, 0.88),
                    ))
                    .style(subtle_icon_button)
                    .padding([7, 8])
                    .on_press(Message::PingNode(node.id)),
                    s.btn_ping,
                ),
                icon_tooltip(
                    button(icons::render(
                        icons::ICON_TRASH,
                        15.0,
                        Color::from_rgb(0.70, 0.74, 0.80),
                    ))
                    .style(subtle_danger_button)
                    .padding([7, 8])
                    .on_press(Message::DeleteNode(node.id)),
                    s.btn_delete,
                ),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([8, 12])
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(Background::Color(if is_active {
                Color::from_rgb(0.14, 0.17, 0.24)
            } else {
                Color::from_rgb(0.125, 0.135, 0.17)
            })),
            border: Border {
                color: if is_active {
                    Color::from_rgb(0.30, 0.42, 1.0)
                } else {
                    Color::from_rgb(0.18, 0.20, 0.25)
                },
                width: 1.0,
                radius: 6.0.into(),
            },
            ..Default::default()
        })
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
                        text(format!("Xray {}", c.version))
                            .size(15)
                            .width(Length::Fill),
                        button(if is_active { s.btn_active } else { s.btn_use })
                            .style(move |t, st| {
                                if is_active {
                                    button::primary(t, st)
                                } else {
                                    dark_surface_button(t, st)
                                }
                            })
                            .padding([7, 14])
                            .on_press(Message::SelectCoreVersion(ver)),
                        icon_tooltip(
                            button(icons::render(
                                icons::ICON_TRASH,
                                15.0,
                                Color::from_rgb(0.70, 0.74, 0.80),
                            ))
                            .style(subtle_danger_button)
                            .padding([7, 8])
                            .on_press(Message::DeleteCoreVersion(ver_del)),
                            s.btn_delete,
                        ),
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
                let is_downloading = self.downloading_release_idx == Some(idx);
                let size_mb = rel.size_bytes as f64 / (1024.0 * 1024.0);

                let action_btn: Element<'_, Message> = if already {
                    text(s.btn_installed)
                        .size(13)
                        .color(Color::from_rgb(0.45, 0.85, 0.55))
                        .into()
                } else if is_downloading {
                    text(s.btn_downloading)
                        .size(13)
                        .color(Color::from_rgb(0.65, 0.72, 0.82))
                        .into()
                } else if self.downloading_release_idx.is_some() {
                    button(icons::render(
                        icons::ICON_DOWNLOAD,
                        15.0,
                        Color::from_rgb(0.45, 0.48, 0.55),
                    ))
                    .style(subtle_icon_button)
                    .padding([7, 10])
                    .into()
                } else {
                    icon_tooltip(
                        button(icons::render(
                            icons::ICON_DOWNLOAD,
                            15.0,
                            Color::from_rgb(0.86, 0.90, 0.96),
                        ))
                        .style(dark_surface_button)
                        .padding([7, 10])
                        .on_press(Message::InstallRelease(idx)),
                        s.btn_download,
                    )
                };

                container(
                    row![
                        column![
                            text(&rel.tag_name).size(15),
                            text(format!("{} • {:.1} MB", rel.published_at, size_mb))
                                .size(12)
                                .color(Color::from_rgb(0.6, 0.65, 0.72)),
                        ]
                        .width(Length::Fill),
                        action_btn,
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

        let remote_section: Element<'_, Message> = if self.is_fetching_releases && remote.is_empty() {
            text(s.status_fetching_releases)
                .size(13)
                .color(Color::from_rgb(0.65, 0.72, 0.82))
                .into()
        } else if remote.is_empty() {
            text(s.empty_remote_releases)
                .size(13)
                .color(Color::from_rgb(0.55, 0.58, 0.65))
                .into()
        } else {
            scrollable(
                column(remote)
                    .spacing(6)
                    .padding(iced::Padding {
                        top: 0.0,
                        right: 12.0,
                        bottom: 0.0,
                        left: 0.0,
                    }),
            )
            .height(Length::Fill)
            .into()
        };

        column![
            row![
                text(s.cores_title).size(24).width(Length::Fill),
                icon_tooltip(
                    button(icons::render(
                        icons::ICON_REFRESH,
                        16.0,
                        Color::from_rgb(0.86, 0.90, 0.96),
                    ))
                    .style(dark_surface_button)
                    .padding([8, 10])
                    .on_press(Message::FetchReleases),
                    s.btn_check_releases,
                ),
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
                text(s.logs_title).size(24).width(Length::Fill),
                icon_tooltip(
                    button(icons::render(
                        icons::ICON_COPY,
                        15.0,
                        Color::from_rgb(0.75, 0.80, 0.88),
                    ))
                    .style(subtle_icon_button)
                    .padding([7, 8])
                    .on_press(Message::CopyLogs),
                    s.btn_copy,
                ),
                icon_tooltip(
                    button(icons::render(
                        icons::ICON_TRASH,
                        15.0,
                        Color::from_rgb(0.70, 0.74, 0.80),
                    ))
                    .style(subtle_danger_button)
                    .padding([7, 8])
                    .on_press(Message::ClearLogs),
                    s.btn_clear,
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            container(
                scrollable(column(lines).spacing(4))
                    .id(self.logs_scroll_id.clone())
                    .height(Length::Fill),
            )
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

fn icon_tooltip<'a, M: 'a>(
    content: impl Into<Element<'a, M>>,
    tip: &'a str,
) -> Element<'a, M> {
    tooltip(
        content,
        container(text(tip).size(12))
            .padding([5, 9])
            .style(|_| container::Style {
                background: Some(Background::Color(Color::from_rgb(0.08, 0.10, 0.14))),
                border: Border {
                    color: Color::from_rgb(0.24, 0.28, 0.36),
                    width: 1.0,
                    radius: 5.0.into(),
                },
                ..Default::default()
            }),
        tooltip::Position::Top,
    )
    .into()
}

fn open_url_in_browser(url: &str) -> Result<(), String> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("Unsupported subscription URL scheme".to_string());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .creation_flags(0x08000000)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn dark_surface_button(theme: &Theme, status: button::Status) -> button::Style {
    let mut style = button::secondary(theme, status);
    style.text_color = Color::from_rgb(0.88, 0.91, 0.96);
    style.border = Border {
        color: Color::from_rgb(0.24, 0.28, 0.36),
        width: 1.0,
        radius: 6.0.into(),
    };
    style.background = Some(Background::Color(match status {
        button::Status::Hovered => Color::from_rgb(0.21, 0.25, 0.33),
        button::Status::Pressed => Color::from_rgb(0.14, 0.17, 0.23),
        _ => Color::from_rgb(0.16, 0.19, 0.25),
    }));
    style
}

fn subtle_icon_button(theme: &Theme, status: button::Status) -> button::Style {
    let mut style = button::text(theme, status);
    style.border = Border {
        color: Color::TRANSPARENT,
        width: 0.0,
        radius: 6.0.into(),
    };
    match status {
        button::Status::Hovered | button::Status::Pressed => {
            style.text_color = Color::WHITE;
            style.background = Some(Background::Color(Color::from_rgb(0.20, 0.24, 0.32)));
        }
        _ => {
            style.text_color = Color::from_rgb(0.70, 0.75, 0.84);
        }
    }
    style
}

fn subtle_danger_button(theme: &Theme, status: button::Status) -> button::Style {
    let mut style = button::text(theme, status);
    match status {
        button::Status::Hovered | button::Status::Pressed => {
            style.text_color = Color::from_rgb(0.95, 0.42, 0.42);
            style.background = Some(Background::Color(Color::from_rgba(0.85, 0.22, 0.22, 0.14)));
        }
        _ => {
            style.text_color = Color::from_rgb(0.55, 0.58, 0.65);
        }
    }
    style
}

fn format_speed(bps: u64) -> String {
    if bps < 1024 {
        format!("{bps} B/s")
    } else if bps < 1024 * 1024 {
        format!("{:.1} KB/s", bps as f64 / 1024.0)
    } else {
        format!("{:.2} MB/s", bps as f64 / (1024.0 * 1024.0))
    }
}

fn format_profiles_count(count: usize, lang: Language) -> String {
    match lang {
        Language::Russian => {
            let mod100 = count % 100;
            let mod10 = count % 10;
            let word = if (11..=14).contains(&mod100) {
                "профилей"
            } else if mod10 == 1 {
                "профиль"
            } else if (2..=4).contains(&mod10) {
                "профиля"
            } else {
                "профилей"
            };
            format!("{count} {word}")
        }
        Language::English => {
            if count == 1 {
                "1 profile".to_string()
            } else {
                format!("{count} profiles")
            }
        }
    }
}

fn format_sub_meta(sub: &SubModel, node_count: usize, lang: Language) -> String {
    let mut parts = vec![format_profiles_count(node_count, lang)];
    let used = sub.upload_bytes.unwrap_or(0) + sub.download_bytes.unwrap_or(0);
    let used_gb = used as f64 / (1024.0 * 1024.0 * 1024.0);
    match sub.total_bytes {
        Some(0) => {
            parts.push(format!("{used_gb:.1} GB / ∞"));
        }
        Some(total) => {
            let total_gb = total as f64 / (1024.0 * 1024.0 * 1024.0);
            parts.push(format!("{used_gb:.1} / {total_gb:.1} GB"));
        }
        None if used > 0 => {
            parts.push(format!("{used_gb:.1} GB"));
        }
        None => {}
    }
    if let Some(exp) = sub.expire_timestamp {
        if exp > 0 {
            if let Some(dt) = DateTime::<Utc>::from_timestamp(exp, 0) {
                parts.push(dt.format("%Y-%m-%d").to_string());
            }
        }
    }
    parts.join(" • ")
}
