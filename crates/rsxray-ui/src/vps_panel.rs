use std::collections::HashMap;

use chrono::Utc;
use iced::widget::{
    Space, button, checkbox, column, container, pick_list, row, scrollable, svg, text, text_input,
};
use iced::{Alignment, Background, Border, Color, Element, Length};
use qrcode::QrCode;
use qrcode::render::svg as qr_svg;
use rsxray_core::models::{Language, Protocol, ProxyNode, Transport};
use rsxray_core::vps::manager::TrafficOutcome;
use rsxray_core::vps::models::{
    DeployOptions, InboundSpec, SecurityKind, ServerInbound, ServiceAction, SshAuth,
    TransportKind, VpsServer, VpsStatus,
};
use rsxray_core::vps::server_config::{build_client_uri, to_proxy_node};
use uuid::Uuid;

use crate::icons;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteTarget {
    Server(Uuid),
    RemoteXray(Uuid),
    Inbound(Uuid, Uuid),
    Client(Uuid, Uuid, Uuid),
}

#[derive(Debug, Clone)]
pub enum VpsMessage {
    SelectServer(Uuid),
    ToggleWizard(bool),
    EditServer(Uuid),
    ToggleAddInbound(bool),
    EditInbound(Uuid, Uuid),
    FormName(String),
    FormHost(String),
    FormPort(String),
    FormUser(String),
    FormToggleAuthKey(bool),
    FormPassword(String),
    FormKeyPath(String),
    FormKeyPassphrase(String),
    PickSshKeyFile,
    SshKeyFilePicked(Option<String>),
    IbProtocol(Protocol),
    IbPort(String),
    IbTransport(TransportKind),
    IbSecurity(SecurityKind),
    IbSni(String),
    IbPath(String),
    IbCertFile(String),
    IbKeyFile(String),
    IbFirstClient(String),
    FormToggleBbr(bool),
    FormToggleFirewall(bool),
    FormToggleAddToClient(bool),
    RetryDeploymentSave,
    SaveAndDeploy,
    SaveWithoutDeploy,
    DeployFinished(VpsServer, Result<(ServerInbound, VpsStatus, Option<String>), String>),
    DeployOnExisting(Uuid),
    DeployExistingFinished(Uuid, Result<(ServerInbound, VpsStatus, Option<String>), String>),
    CreateInbound(Uuid),
    InboundCreated(Uuid, Result<ServerInbound, String>),
    UpdateInbound(Uuid, Uuid),
    InboundUpdated(Uuid, Result<Vec<ServerInbound>, String>),
    RegenerateRealityKeys(Uuid, Uuid),
    UpgradeXray(Uuid),
    XrayUpgraded(Uuid, Result<(VpsStatus, TrafficOutcome), String>),
    XrayUninstalled(Uuid, Result<VpsStatus, String>),
    RequestDelete(DeleteTarget),
    CancelDelete,
    ConfirmDelete(DeleteTarget),
    RefreshStatus(Uuid),
    StatusFetched(
        Uuid,
        TrafficOutcome,
        Result<
            (
                VpsStatus,
                Option<Vec<ServerInbound>>,
                Option<String>,
            ),
            String,
        >,
    ),
    TrustNewHostKey(Uuid),
    ControlService(Uuid, ServiceAction),
    ServiceControlled(Uuid, Result<TrafficOutcome, String>),
    FetchLogs(Uuid),
    LogsFetched(Uuid, Result<String, String>),
    CloseLogs,
    NewClientNameChanged(Uuid, String),
    NewClientLimitChanged(Uuid, String),
    NewClientDaysChanged(Uuid, String),
    AddClient(Uuid, Uuid),
    ToggleClientEnabled(Uuid, Uuid, Uuid),
    ConfigSynced(Uuid, Result<Vec<ServerInbound>, String>),
    CopyClientUri(String),
    ToggleClientConnection {
        client_id: Uuid,
        uri: String,
        node: ProxyNode,
    },
    CloseConnectionPreview,
    AddClientToLocal(ProxyNode),
}

pub struct ClientConnectionPreview {
    pub client_id: Uuid,
    pub uri: String,
    pub node: ProxyNode,
    pub qr_svg: Vec<u8>,
}

pub struct VpsPanelState {
    pub deployment_unsaved: bool,
    pub deployed_new_server: Option<Uuid>,
    pub selected_server_id: Option<Uuid>,
    pub show_wizard: bool,
    pub editing_server_id: Option<Uuid>,
    pub show_add_inbound: bool,
    pub editing_inbound_id: Option<Uuid>,
    pub form_name: String,
    pub form_host: String,
    pub form_port: String,
    pub form_user: String,
    pub form_use_key: bool,
    pub form_password: String,
    pub form_key_path: String,
    pub form_key_passphrase: String,
    pub ib_protocol: Protocol,
    pub ib_port: String,
    pub ib_transport: TransportKind,
    pub ib_security: SecurityKind,
    pub ib_sni: String,
    pub ib_path: String,
    pub ib_cert_file: String,
    pub ib_key_file: String,
    pub ib_first_client: String,
    pub form_bbr: bool,
    pub form_firewall: bool,
    pub form_add_to_client: bool,
    pub new_client_names: HashMap<Uuid, String>,
    pub new_client_limits: HashMap<Uuid, String>,
    pub new_client_days: HashMap<Uuid, String>,
    pub busy_servers: HashMap<Uuid, Option<String>>,
    pub wizard_busy: bool,
    pub wizard_busy_label: Option<String>,
    pub deploy_logs: Vec<String>,
    pub remote_logs: Option<String>,
    pub remote_logs_scroll_id: iced::widget::Id,
    pub connection_preview: Option<ClientConnectionPreview>,
    pub confirm_delete: Option<DeleteTarget>,
    pub host_key_mismatch: Option<(Uuid, String)>,
}

impl Default for VpsPanelState {
    fn default() -> Self {
        Self {
            selected_server_id: None,
            deployment_unsaved: false,
            deployed_new_server: None,
            show_wizard: false,
            editing_server_id: None,
            show_add_inbound: false,
            editing_inbound_id: None,
            form_name: String::new(),
            form_host: String::new(),
            form_port: "22".to_string(),
            form_user: "root".to_string(),
            form_use_key: false,
            form_password: String::new(),
            form_key_path: "~/.ssh/id_ed25519".to_string(),
            form_key_passphrase: String::new(),
            ib_protocol: Protocol::Vless,
            ib_port: "443".to_string(),
            ib_transport: TransportKind::Tcp,
            ib_security: SecurityKind::Reality,
            ib_sni: "www.microsoft.com".to_string(),
            ib_path: "/ws".to_string(),
            ib_cert_file: "/etc/ssl/xray/fullchain.pem".to_string(),
            ib_key_file: "/etc/ssl/xray/privkey.key".to_string(),
            ib_first_client: "Main".to_string(),
            form_bbr: true,
            form_firewall: true,
            form_add_to_client: true,
            new_client_names: HashMap::new(),
            new_client_limits: HashMap::new(),
            new_client_days: HashMap::new(),
            busy_servers: HashMap::new(),
            wizard_busy: false,
            wizard_busy_label: None,
            deploy_logs: Vec::new(),
            remote_logs: None,
            remote_logs_scroll_id: iced::widget::Id::unique(),
            connection_preview: None,
            confirm_delete: None,
            host_key_mismatch: None,
        }
    }
}

impl VpsPanelState {
    pub fn is_server_busy(&self, id: Uuid) -> bool {
        self.busy_servers.contains_key(&id)
    }

    pub fn server_busy_label(&self, id: Uuid) -> Option<&str> {
        self.busy_servers.get(&id).and_then(|o| o.as_deref())
    }

    pub fn set_server_busy(&mut self, id: Uuid, label: Option<String>) {
        self.busy_servers.insert(id, label);
    }

    pub fn clear_server_busy(&mut self, id: Uuid) {
        self.busy_servers.remove(&id);
    }
}

impl VpsPanelState {
    pub fn reset_ssh_form(&mut self) {
        self.editing_server_id = None;
        self.form_name.clear();
        self.form_host.clear();
        self.form_port = "22".to_string();
        self.form_user = "root".to_string();
        self.form_use_key = false;
        self.form_password.clear();
        self.form_key_path = "~/.ssh/id_ed25519".to_string();
        self.form_key_passphrase.clear();
        self.deploy_logs.clear();
    }

    pub fn load_server_into_form(&mut self, srv: &VpsServer) {
        self.editing_server_id = Some(srv.id);
        self.form_name = srv.name.clone();
        self.form_host = srv.host.clone();
        self.form_port = srv.port.to_string();
        self.form_user = srv.username.clone();
        match &srv.auth {
            SshAuth::Password { password } => {
                self.form_use_key = false;
                self.form_password = password.clone();
            }
            SshAuth::PrivateKeyPath { path, passphrase } => {
                self.form_use_key = true;
                self.form_key_path = path.clone();
                self.form_key_passphrase = passphrase.clone().unwrap_or_default();
            }
            SshAuth::PrivateKey { passphrase, .. } => {
                self.form_use_key = true;
                self.form_key_passphrase = passphrase.clone().unwrap_or_default();
            }
        }
        self.deploy_logs.clear();
        self.show_wizard = true;
    }

    pub fn load_inbound_into_form(&mut self, ib: &ServerInbound) {
        self.editing_inbound_id = Some(ib.id);
        self.ib_protocol = ib.protocol.clone();
        self.ib_port = ib.port.to_string();
        self.ib_transport = match &ib.transport {
            Transport::Tcp { .. } => TransportKind::Tcp,
            Transport::Ws { path, .. } => {
                if let Some(p) = path {
                    self.ib_path = p.clone();
                }
                TransportKind::Ws
            }
            Transport::Grpc { service_name, .. } => {
                if let Some(sn) = service_name {
                    self.ib_path = sn.clone();
                }
                TransportKind::Grpc
            }
            Transport::Xhttp { path, .. } => {
                if let Some(p) = path {
                    self.ib_path = p.clone();
                }
                TransportKind::Xhttp
            }
            Transport::HttpUpgrade { path, .. } => {
                if let Some(p) = path {
                    self.ib_path = p.clone();
                }
                TransportKind::HttpUpgrade
            }
        };
        if let Some(r) = &ib.reality {
            self.ib_security = SecurityKind::Reality;
            if let Some(sni) = r.server_names.first() {
                self.ib_sni = sni.clone();
            }
        } else if let Some(t) = &ib.tls {
            self.ib_security = SecurityKind::Tls;
            self.ib_sni = t.server_name.clone();
            self.ib_cert_file = t.cert_file.clone();
            self.ib_key_file = t.key_file.clone();
        } else {
            self.ib_security = SecurityKind::None;
        }
        self.show_add_inbound = true;
    }

    pub fn apply_protocol_defaults(&mut self, proto: Protocol) {
        self.ib_protocol = proto.clone();
        match proto {
            Protocol::Vless => {
                self.ib_security = SecurityKind::Reality;
                if self.ib_port == "8388" {
                    self.ib_port = "443".to_string();
                }
            }
            Protocol::Trojan | Protocol::Vmess => {
                if self.ib_security == SecurityKind::Reality {
                    self.ib_security = SecurityKind::Tls;
                }
                if self.ib_port == "8388" {
                    self.ib_port = "443".to_string();
                }
            }
            Protocol::Shadowsocks => {
                self.ib_security = SecurityKind::None;
                self.ib_transport = TransportKind::Tcp;
                if self.ib_port == "443" {
                    self.ib_port = "8388".to_string();
                }
            }
        }
    }

    pub fn build_server_from_form(&self, ru: bool) -> Result<VpsServer, String> {
        let host = self.form_host.trim().to_string();
        if host.is_empty() {
            return Err(if ru {
                "Укажите IP или хост сервера"
            } else {
                "Enter server IP or hostname"
            }
            .to_string());
        }
        let port = parse_port(self.form_port.trim(), ru)?;
        let username = if self.form_user.trim().is_empty() {
            "root".to_string()
        } else {
            self.form_user.trim().to_string()
        };
        let name = if self.form_name.trim().is_empty() {
            host.clone()
        } else {
            self.form_name.trim().to_string()
        };
        let auth = if self.form_use_key {
            let path = expand_tilde(self.form_key_path.trim());
            if path.is_empty() {
                return Err(if ru {
                    "Укажите путь к файлу SSH-ключа"
                } else {
                    "Enter SSH private key path"
                }
                .to_string());
            }
            SshAuth::PrivateKeyPath {
                path,
                passphrase: (!self.form_key_passphrase.is_empty())
                    .then(|| self.form_key_passphrase.clone()),
            }
        } else {
            SshAuth::Password {
                password: self.form_password.clone(),
            }
        };

        Ok(VpsServer {
            id: self.editing_server_id.unwrap_or_else(Uuid::new_v4),
            name,
            host,
            port,
            username,
            auth,
            inbounds: Vec::new(),
            xray_installed: false,
            xray_version: None,
            os_info: None,
            host_key_fingerprint: None,
            last_status: None,
        })
    }

    pub fn build_inbound_spec(&self, ru: bool) -> Result<InboundSpec, String> {
        let port = parse_port(self.ib_port.trim(), ru)?;
        Ok(InboundSpec {
            protocol: self.ib_protocol.clone(),
            port,
            transport: self.ib_transport,
            security: self.ib_security,
            sni_or_domain: self.ib_sni.trim().to_string(),
            ws_or_grpc_path: self.ib_path.trim().to_string(),
            tls_cert_file: self.ib_cert_file.trim().to_string(),
            tls_key_file: self.ib_key_file.trim().to_string(),
            first_client_name: self.ib_first_client.trim().to_string(),
        })
    }

    pub fn build_deploy_options(&self, ru: bool) -> Result<DeployOptions, String> {
        Ok(DeployOptions {
            inbound: self.build_inbound_spec(ru)?,
            xray_version: None,
            enable_bbr: self.form_bbr,
            configure_firewall: self.form_firewall,
            add_to_local_client: self.form_add_to_client,
        })
    }

    pub fn generate_qr_svg(uri: &str) -> Option<Vec<u8>> {
        let code = QrCode::new(uri.as_bytes()).ok()?;
        let svg_str = code
            .render()
            .min_dimensions(220, 220)
            .dark_color(qr_svg::Color("#111318"))
            .light_color(qr_svg::Color("#FFFFFF"))
            .build();
        Some(svg_str.into_bytes())
    }

    pub fn deployment_save_result(&mut self, saved: bool) {
        self.deployment_unsaved = !saved;
        if !saved { return; }
        if let Some(id) = self.deployed_new_server.take() {
            self.selected_server_id = Some(id);
            self.show_wizard = false;
            self.reset_ssh_form();
        }
        self.deploy_logs.clear();
    }

    pub fn view<'a>(
        &'a self,
        servers: &'a [VpsServer],
        lang: Language,
    ) -> Element<'a, VpsMessage> {
        let ru = lang == Language::Russian;

        if self.deployment_unsaved {
            return container(column![
                text(if ru {
                    "Сервер настроен. Локальные данные ещё не сохранены."
                } else {
                    "Server deployed. Local changes have not been saved."
                }),
                button(text(if ru { "Повторить сохранение" } else { "Retry save" }))
                    .on_press(VpsMessage::RetryDeploymentSave),
            ].spacing(12)).padding(20).into();
        }

        let make_busy_banner = |label_opt: Option<&'a str>| -> Element<'a, VpsMessage> {
            let label = label_opt.unwrap_or(if ru {
                "Выполняется SSH-операция..."
            } else {
                "Running SSH operation..."
            });
            container(
                row![
                    text("⏳").size(14).color(Color::from_rgb(0.45, 0.72, 1.0)),
                    text(label).size(13).color(Color::from_rgb(0.84, 0.90, 0.98)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding([8, 14])
            .width(Length::Fill)
            .style(|_| container::Style {
                background: Some(Background::Color(Color::from_rgb(0.11, 0.16, 0.25))),
                border: Border {
                    color: Color::from_rgb(0.24, 0.38, 0.62),
                    width: 1.0,
                    radius: 8.0.into(),
                },
                ..Default::default()
            })
            .into()
        };

        if self.show_wizard || servers.is_empty() {
            let wizard_header = row![
                text(if self.editing_server_id.is_some() {
                    if ru { "Настройки VPS" } else { "VPS Settings" }
                } else if ru {
                    "Подключение нового VPS"
                } else {
                    "Connect New VPS"
                })
                .size(18),
                Space::new().width(Length::Fill),
                button(text(if ru { "Назад к панели" } else { "Back to panel" }).size(13))
                    .padding([8, 14])
                    .style(crate::dark_surface_button)
                    .on_press_maybe((!servers.is_empty()).then_some(VpsMessage::ToggleWizard(false))),
            ]
            .align_y(Alignment::Center);

            let busy_banner: Element<'a, VpsMessage> = if self.wizard_busy {
                make_busy_banner(self.wizard_busy_label.as_deref())
            } else {
                Space::new().height(0).into()
            };

            return column![
                wizard_header,
                busy_banner,
                Space::new().height(8),
                self.view_wizard(ru, servers.is_empty())
            ]
            .spacing(6)
            .into();
        }

        let mut selector_row = row![].spacing(8).align_y(Alignment::Center);
        let active_id = self
            .selected_server_id
            .filter(|id| servers.iter().any(|s| s.id == *id))
            .or_else(|| servers.first().map(|s| s.id));

        for srv in servers {
            let is_sel = Some(srv.id) == active_id;
            let online = srv.last_status.as_ref().is_some_and(|st| st.online);
            let dot_color = if online {
                Color::from_rgb(0.35, 0.83, 0.51)
            } else {
                Color::from_rgb(0.50, 0.54, 0.62)
            };
            selector_row = selector_row.push(
                button(
                    row![
                        text("●").size(10).color(dot_color),
                        text(&srv.name).size(13),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding([7, 12])
                .style(move |t, st| {
                    if is_sel {
                        selected_chip_button(t, st)
                    } else {
                        crate::dark_surface_button(t, st)
                    }
                })
                .on_press(VpsMessage::SelectServer(srv.id)),
            );
        }

        let top_bar = row![
            scrollable(selector_row)
                .direction(scrollable::Direction::Horizontal(
                    scrollable::Scrollbar::new().width(4).scroller_width(4)
                ))
                .width(Length::Fill),
            button(
                row![
                    icons::render(icons::ICON_PLUS, 14.0, Color::from_rgb(0.86, 0.90, 0.96)),
                    text(if ru { "Добавить VPS" } else { "Add VPS" }).size(13),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding([7, 13])
            .style(crate::dark_surface_button)
            .on_press(VpsMessage::ToggleWizard(true)),
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        let selected = active_id.and_then(|id| servers.iter().find(|s| s.id == id));

        let body: Element<'a, VpsMessage> = if let Some(srv) = selected {
            self.view_server_details(srv, ru)
        } else {
            text("").into()
        };

        let active_busy = active_id.is_some_and(|id| self.is_server_busy(id));
        let mut root = column![top_bar].height(Length::Fill);
        if let Some(id) = active_id.filter(|id| self.is_server_busy(*id)) {
            root = root
                .push(Space::new().height(10))
                .push(make_busy_banner(self.server_busy_label(id)));
        }
        let _ = active_busy;
        root.push(Space::new().height(10))
            .push(
                scrollable(
                    container(body).padding(iced::Padding {
                        top: 0.0,
                        right: 16.0,
                        bottom: 0.0,
                        left: 0.0,
                    }),
                )
                .direction(scrollable::Direction::Vertical(
                    scrollable::Scrollbar::new().width(6).scroller_width(6),
                ))
                .height(Length::Fill),
            )
            .into()
    }

    fn view_inbound_fields(&self, ru: bool, show_first_client: bool) -> Element<'_, VpsMessage> {
        let protocols = vec![
            Protocol::Vless,
            Protocol::Vmess,
            Protocol::Trojan,
            Protocol::Shadowsocks,
        ];
        let transports = if self.ib_protocol == Protocol::Shadowsocks {
            vec![TransportKind::Tcp]
        } else {
            vec![
                TransportKind::Tcp,
                TransportKind::Ws,
                TransportKind::Grpc,
                TransportKind::Xhttp,
                TransportKind::HttpUpgrade,
            ]
        };
        let securities = match self.ib_protocol {
            Protocol::Vless => vec![SecurityKind::Reality, SecurityKind::Tls, SecurityKind::None],
            Protocol::Trojan | Protocol::Vmess => vec![SecurityKind::Tls, SecurityKind::None],
            Protocol::Shadowsocks => vec![SecurityKind::None],
        };

        let mut col = column![
            row![
                column![
                    text(if ru { "Протокол" } else { "Protocol" }).size(12).color(muted()),
                    pick_list(protocols, Some(self.ib_protocol.clone()), VpsMessage::IbProtocol)
                        .width(Length::Fill),
                ]
                .spacing(4)
                .width(Length::FillPortion(2)),
                column![
                    text(if ru { "Транспорт" } else { "Transport" }).size(12).color(muted()),
                    pick_list(transports, Some(self.ib_transport), VpsMessage::IbTransport)
                        .width(Length::Fill),
                ]
                .spacing(4)
                .width(Length::FillPortion(2)),
                column![
                    text(if ru { "Безопасность" } else { "Security" }).size(12).color(muted()),
                    pick_list(securities, Some(self.ib_security), VpsMessage::IbSecurity)
                        .width(Length::Fill),
                ]
                .spacing(4)
                .width(Length::FillPortion(2)),
                column![
                    text(if ru { "Порт" } else { "Port" }).size(12).color(muted()),
                    text_input("443", &self.ib_port)
                        .on_input(VpsMessage::IbPort)
                        .padding(8),
                ]
                .spacing(4)
                .width(Length::FillPortion(1)),
            ]
            .spacing(10),
        ]
        .spacing(10);

        let needs_sni = self.ib_security != SecurityKind::None || self.ib_transport != TransportKind::Tcp;
        let needs_path = self.ib_transport != TransportKind::Tcp;

        if needs_sni || needs_path || show_first_client {
            let mut row2 = row![].spacing(10);
            if needs_sni {
                row2 = row2.push(
                    column![
                        text(if self.ib_security == SecurityKind::Tls {
                            if ru { "Домен (SNI)" } else { "Domain (SNI)" }
                        } else if ru {
                            "SNI / Маскировка"
                        } else {
                            "SNI / Masking"
                        })
                        .size(12)
                        .color(muted()),
                        text_input("www.microsoft.com", &self.ib_sni)
                            .on_input(VpsMessage::IbSni)
                            .padding(8),
                    ]
                    .spacing(4)
                    .width(Length::FillPortion(2)),
                );
            }
            if needs_path {
                row2 = row2.push(
                    column![
                        text(if self.ib_transport == TransportKind::Grpc {
                            "gRPC serviceName"
                        } else if ru {
                            "Путь (Path)"
                        } else {
                            "Path"
                        })
                        .size(12)
                        .color(muted()),
                        text_input("/ws", &self.ib_path)
                            .on_input(VpsMessage::IbPath)
                            .padding(8),
                    ]
                    .spacing(4)
                    .width(Length::FillPortion(2)),
                );
            }
            if show_first_client {
                row2 = row2.push(
                    column![
                        text(if ru { "Первый клиент" } else { "First Client" })
                            .size(12)
                            .color(muted()),
                        text_input("Main", &self.ib_first_client)
                            .on_input(VpsMessage::IbFirstClient)
                            .padding(8),
                    ]
                    .spacing(4)
                    .width(Length::FillPortion(1)),
                );
            }
            col = col.push(row2);
        }

        if self.ib_security == SecurityKind::Tls {
            col = col.push(
                row![
                    column![
                        text(if ru { "Путь к сертификату (.pem/.crt)" } else { "Certificate File" })
                            .size(12)
                            .color(muted()),
                        text_input("/etc/ssl/xray/fullchain.pem", &self.ib_cert_file)
                            .on_input(VpsMessage::IbCertFile)
                            .padding(8),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    column![
                        text(if ru { "Путь к приватному ключу (.key)" } else { "Private Key File" })
                            .size(12)
                            .color(muted()),
                        text_input("/etc/ssl/xray/privkey.key", &self.ib_key_file)
                            .on_input(VpsMessage::IbKeyFile)
                            .padding(8),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                ]
                .spacing(10),
            );
        }

        col.into()
    }

    fn view_wizard(&self, ru: bool, is_empty: bool) -> Element<'_, VpsMessage> {
        let is_editing = self.editing_server_id.is_some();
        let subtitle = if is_editing {
            if ru {
                "Редактирование параметров SSH-подключения к VPS"
            } else {
                "Edit VPS SSH connection settings"
            }
        } else if is_empty {
            if ru {
                "Добавьте свой первый Linux VPS — RsXray установит Xray-core, настроит выбранный протокол и создаст профиль подключения."
            } else {
                "Add your first Linux VPS — RsXray will install Xray-core, configure the selected protocol, and create a client profile."
            }
        } else if ru {
            "Подключение по SSH и развёртывание Xray в 1 клик"
        } else {
            "SSH connection & 1-click Xray deployment"
        };

        let auth_input: Element<'_, VpsMessage> = if self.form_use_key {
            column![
                row![
                    text_input("~/.ssh/id_ed25519", &self.form_key_path)
                        .on_input(VpsMessage::FormKeyPath)
                        .padding(8)
                        .width(Length::Fill),
                    button(text(if ru { "Обзор..." } else { "Browse..." }).size(12))
                        .padding([8, 12])
                        .style(crate::dark_surface_button)
                        .on_press(VpsMessage::PickSshKeyFile),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                text_input(
                    if ru {
                        "Пароль от ключа / passphrase (если есть)"
                    } else {
                        "Key passphrase (optional)"
                    },
                    &self.form_key_passphrase,
                )
                .secure(true)
                .on_input(VpsMessage::FormKeyPassphrase)
                .padding(8),
            ]
            .spacing(6)
            .into()
        } else {
            text_input("••••••••", &self.form_password)
                .secure(true)
                .on_input(VpsMessage::FormPassword)
                .padding(8)
                .into()
        };

        let ssh_card = card_container(
            column![
                text(if ru { "1. Подключение по SSH" } else { "1. SSH Connection" }).size(16),
                Space::new().height(8),
                row![
                    column![
                        text(if ru { "Название" } else { "Name" }).size(12).color(muted()),
                        text_input("DE-Frankfurt", &self.form_name)
                            .on_input(VpsMessage::FormName)
                            .padding(8),
                    ]
                    .spacing(4)
                    .width(Length::FillPortion(2)),
                    column![
                        text("IP / Host").size(12).color(muted()),
                        text_input("185.22.xx.xx", &self.form_host)
                            .on_input(VpsMessage::FormHost)
                            .padding(8),
                    ]
                    .spacing(4)
                    .width(Length::FillPortion(3)),
                    column![
                        text(if ru { "Порт" } else { "Port" }).size(12).color(muted()),
                        text_input("22", &self.form_port)
                            .on_input(VpsMessage::FormPort)
                            .padding(8),
                    ]
                    .spacing(4)
                    .width(Length::FillPortion(1)),
                ]
                .spacing(10),
                Space::new().height(8),
                row![
                    column![
                        text(if ru { "Пользователь" } else { "Username" }).size(12).color(muted()),
                        text_input("root", &self.form_user)
                            .on_input(VpsMessage::FormUser)
                            .padding(8),
                    ]
                    .spacing(4)
                    .width(Length::FillPortion(1)),
                    column![
                        text(if self.form_use_key {
                            if ru { "Путь к SSH-ключу" } else { "SSH Key Path" }
                        } else if ru {
                            "Пароль SSH"
                        } else {
                            "SSH Password"
                        })
                        .size(12)
                        .color(muted()),
                        auth_input,
                    ]
                    .spacing(4)
                    .width(Length::FillPortion(2)),
                ]
                .spacing(10),
                Space::new().height(8),
                checkbox(self.form_use_key)
                    .label(if ru {
                        "Использовать SSH-ключ вместо пароля"
                    } else {
                        "Use SSH private key instead of password"
                    })
                    .on_toggle(VpsMessage::FormToggleAuthKey),
            ]
            .spacing(4),
        );

        let mut wizard_col = column![
            text(subtitle).size(13).color(muted()),
            Space::new().height(12),
            ssh_card,
        ]
        .spacing(4);

        if is_editing {
            wizard_col = wizard_col.push(Space::new().height(10));
            wizard_col = wizard_col.push(
                row![
                    button(text(if ru { "Сохранить изменения" } else { "Save Changes" }).size(14))
                        .padding([10, 18])
                        .style(button::primary)
                        .on_press(VpsMessage::SaveWithoutDeploy),
                    button(text(if ru { "Отмена" } else { "Cancel" }).size(13))
                        .padding([10, 14])
                        .style(crate::dark_surface_button)
                        .on_press(VpsMessage::ToggleWizard(false)),
                ]
                .spacing(10),
            );
        } else {
            let xray_card = card_container(
                column![
                    text(if ru { "2. Настройка Inbound (Протокол и транспорт)" } else { "2. Inbound Setup" })
                        .size(16),
                    Space::new().height(8),
                    self.view_inbound_fields(ru, true),
                    Space::new().height(10),
                    row![
                        checkbox(self.form_bbr)
                            .label(if ru { "Включить TCP BBR" } else { "Enable TCP BBR" })
                            .on_toggle(VpsMessage::FormToggleBbr),
                        checkbox(self.form_firewall)
                            .label(if ru { "Открыть порт в UFW" } else { "Open port in UFW" })
                            .on_toggle(VpsMessage::FormToggleFirewall),
                        checkbox(self.form_add_to_client)
                            .label(if ru { "Добавить профиль в клиент" } else { "Add profile to client" })
                            .on_toggle(VpsMessage::FormToggleAddToClient),
                    ]
                    .spacing(14)
                    .wrap(),
                    Space::new().height(14),
                    row![
                        button(
                            text(if self.wizard_busy {
                                if ru { "Выполняется..." } else { "Working..." }
                            } else if ru {
                                "Установить и запустить Xray"
                            } else {
                                "Install & Start Xray"
                            })
                            .size(14),
                        )
                        .padding([10, 18])
                        .style(button::primary)
                        .on_press_maybe((!self.wizard_busy).then_some(VpsMessage::SaveAndDeploy)),
                        button(
                            text(if ru {
                                "Только подключить (уже установлен)"
                            } else {
                                "Connect only (already installed)"
                            })
                            .size(13),
                        )
                        .padding([10, 14])
                        .style(crate::dark_surface_button)
                        .on_press_maybe((!self.wizard_busy).then_some(VpsMessage::SaveWithoutDeploy)),
                    ]
                    .spacing(10)
                    .wrap(),
                ]
                .spacing(4),
            );
            wizard_col = wizard_col.push(Space::new().height(12));
            wizard_col = wizard_col.push(xray_card);
        }

        if !self.deploy_logs.is_empty() {
            let log_lines = self.deploy_logs.join("\n");
            let log_box = container(
                column![
                    text(if ru { "Прогресс установки" } else { "Deployment Progress" })
                        .size(13)
                        .color(muted()),
                    Space::new().height(6),
                    scrollable(
                        text(log_lines)
                            .size(12)
                            .color(Color::from_rgb(0.75, 0.85, 0.92))
                    )
                    .height(140),
                ],
            )
            .padding(12)
            .width(Length::Fill)
            .style(|_| container::Style {
                background: Some(Background::Color(Color::from_rgb(0.07, 0.08, 0.10))),
                border: Border {
                    color: Color::from_rgb(0.18, 0.20, 0.24),
                    width: 1.0,
                    radius: 8.0.into(),
                },
                ..Default::default()
            });
            wizard_col = wizard_col.push(Space::new().height(12));
            wizard_col = wizard_col.push(log_box);
        }

        scrollable(container(wizard_col).padding(iced::Padding {
            top: 0.0,
            right: 16.0,
            bottom: 0.0,
            left: 0.0,
        }))
        .direction(scrollable::Direction::Vertical(
            scrollable::Scrollbar::new().width(6).scroller_width(6),
        ))
        .height(Length::Fill)
        .into()
    }

    fn view_server_details<'a>(&'a self, srv: &'a VpsServer, ru: bool) -> Element<'a, VpsMessage> {
        let srv_busy = self.is_server_busy(srv.id);
        let st = srv.last_status.as_ref();
        let xray_running = st.is_some_and(|s| s.xray_running);
        let xray_installed = st.map(|s| s.xray_installed).unwrap_or(srv.xray_installed);
        let online = st.is_some_and(|s| s.online);

        let status_label = if online {
            if xray_running {
                if ru { "● Xray работает" } else { "● Xray running" }
            } else if !xray_installed {
                if ru {
                    "● VPS онлайн (Xray не установлен)"
                } else {
                    "● VPS online (Xray not installed)"
                }
            } else if ru {
                "● VPS онлайн (Xray остановлен)"
            } else {
                "● VPS online (Xray stopped)"
            }
        } else if ru {
            "○ Статус не обновлён"
        } else {
            "○ Status not fetched"
        };

        let status_color = if xray_running {
            Color::from_rgb(0.25, 0.85, 0.45)
        } else if online {
            Color::from_rgb(0.95, 0.72, 0.25)
        } else {
            muted()
        };

        let srv_delete_ctrl: Element<'a, VpsMessage> =
            if self.confirm_delete == Some(DeleteTarget::Server(srv.id)) {
                row![
                    button(text(if ru { "Удалить?" } else { "Confirm" }).size(12))
                        .padding([6, 10])
                        .style(button::danger)
                        .on_press(VpsMessage::ConfirmDelete(DeleteTarget::Server(srv.id))),
                    button(text(if ru { "Отмена" } else { "Cancel" }).size(12))
                        .padding([6, 8])
                        .style(crate::dark_surface_button)
                        .on_press(VpsMessage::CancelDelete),
                ]
                .spacing(4)
                .into()
            } else {
                crate::icon_tooltip(
                    button(icons::render(
                        icons::ICON_TRASH,
                        15.0,
                        Color::from_rgb(0.70, 0.74, 0.80),
                    ))
                    .padding([7, 8])
                    .style(crate::subtle_danger_button)
                    .on_press(VpsMessage::RequestDelete(DeleteTarget::Server(srv.id))),
                    if ru { "Удалить сервер" } else { "Delete Server" },
                )
            };

        let mut action_btns = row![
            crate::icon_tooltip(
                button(icons::render(
                    icons::ICON_REFRESH,
                    15.0,
                    Color::from_rgb(0.86, 0.90, 0.96),
                ))
                .padding([7, 9])
                .style(crate::dark_surface_button)
                .on_press_maybe((!srv_busy).then_some(VpsMessage::RefreshStatus(srv.id))),
                if ru { "Обновить статус" } else { "Refresh Status" },
            ),
            button(text(if ru { "Изменить" } else { "Edit" }).size(12))
                .padding([7, 11])
                .style(crate::dark_surface_button)
                .on_press(VpsMessage::EditServer(srv.id)),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        if xray_installed {
            let uninstall_xray_ctrl: Element<'a, VpsMessage> =
                if self.confirm_delete == Some(DeleteTarget::RemoteXray(srv.id)) {
                    row![
                        button(text(if ru { "Удалить Xray?" } else { "Uninstall Xray?" }).size(12))
                            .padding([6, 10])
                            .style(button::danger)
                            .on_press_maybe((!srv_busy).then_some(
                                VpsMessage::ConfirmDelete(DeleteTarget::RemoteXray(srv.id))
                            )),
                        button(text(if ru { "Отмена" } else { "Cancel" }).size(12))
                            .padding([6, 8])
                            .style(crate::dark_surface_button)
                            .on_press(VpsMessage::CancelDelete),
                    ]
                    .spacing(4)
                    .into()
                } else {
                    crate::icon_tooltip(
                        button(text(if ru { "Удалить Xray" } else { "Uninstall Xray" }).size(12))
                            .padding([7, 10])
                            .style(crate::subtle_danger_button)
                            .on_press_maybe((!srv_busy).then_some(
                                VpsMessage::RequestDelete(DeleteTarget::RemoteXray(srv.id))
                            )),
                        if ru {
                            "Остановить и удалить Xray-core с VPS"
                        } else {
                            "Stop and remove Xray-core from VPS"
                        },
                    )
                };

            action_btns = action_btns
                .push(crate::icon_tooltip(
                    button(icons::render(
                        icons::ICON_TERMINAL,
                        15.0,
                        Color::from_rgb(0.86, 0.90, 0.96),
                    ))
                    .padding([7, 9])
                    .style(crate::dark_surface_button)
                    .on_press_maybe((!srv_busy).then_some(VpsMessage::FetchLogs(srv.id))),
                    if ru { "Логи Xray" } else { "Xray Logs" },
                ))
                .push(crate::icon_tooltip(
                    button(icons::render(
                        icons::ICON_DOWNLOAD,
                        15.0,
                        Color::from_rgb(0.86, 0.90, 0.96),
                    ))
                    .padding([7, 9])
                    .style(crate::dark_surface_button)
                    .on_press_maybe((!srv_busy).then_some(VpsMessage::UpgradeXray(srv.id))),
                    if ru { "Обновить Xray-core" } else { "Upgrade Xray-core" },
                ))
                .push(
                    button(text(if ru { "Рестарт" } else { "Restart" }).size(12))
                        .padding([7, 11])
                        .style(crate::dark_surface_button)
                        .on_press_maybe((!srv_busy).then_some(VpsMessage::ControlService(
                            srv.id,
                            ServiceAction::Restart,
                        ))),
                )
                .push(uninstall_xray_ctrl)
                .push(srv_delete_ctrl)
                .push(
                    button(
                        row![
                            icons::render(icons::ICON_POWER, 15.0, Color::WHITE),
                            text(if xray_running {
                                if ru { "Стоп" } else { "Stop" }
                            } else if ru {
                                "Старт"
                            } else {
                                "Start"
                            })
                            .size(13),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    )
                    .padding([8, 16])
                    .style(move |theme, status| {
                        if xray_running {
                            button::danger(theme, status)
                        } else {
                            button::primary(theme, status)
                        }
                    })
                    .on_press_maybe((!srv_busy).then_some(VpsMessage::ControlService(
                        srv.id,
                        if xray_running {
                            ServiceAction::Stop
                        } else {
                            ServiceAction::Start
                        },
                    ))),
                );
        } else {
            action_btns = action_btns.push(srv_delete_ctrl);
        }

        let top_card = card_container(column![
            row![
                column![
                    row![
                        text(&srv.name).size(17),
                        Space::new().width(10),
                        text(status_label).size(12).color(status_color),
                    ]
                    .align_y(Alignment::Center)
                    .wrap(),
                    text(format!(
                        "{}@{}:{}  •  {}  •  Xray {}",
                        srv.username,
                        srv.host,
                        srv.port,
                        st.and_then(|s| s.os_name.as_deref())
                            .or(srv.os_info.as_deref())
                            .unwrap_or("Linux"),
                        st.and_then(|s| s.xray_version.as_deref())
                            .or(srv.xray_version.as_deref())
                            .unwrap_or("—")
                    ))
                    .size(12)
                    .color(muted()),
                ]
                .spacing(3)
                .width(Length::Fill),
                action_btns.wrap(),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            card_divider(),
            row![
                metric_box(
                    "CPU",
                    st.and_then(|s| s.cpu_percent)
                        .map(|c| format!("{c:.1}%"))
                        .unwrap_or_else(|| "—".to_string()),
                ),
                metric_box(
                    "RAM",
                    match (
                        st.and_then(|s| s.ram_used_mb),
                        st.and_then(|s| s.ram_total_mb)
                    ) {
                        (Some(u), Some(t)) => format!("{u} / {t} MB"),
                        _ => "—".to_string(),
                    },
                ),
                metric_box(
                    if ru { "Диск" } else { "Disk" },
                    match (
                        st.and_then(|s| s.disk_used_gb),
                        st.and_then(|s| s.disk_total_gb)
                    ) {
                        (Some(u), Some(t)) => format!("{u:.0} / {t:.0} GB"),
                        _ => "—".to_string(),
                    },
                ),
                metric_box(
                    "Uptime",
                    st.and_then(|s| s.uptime.as_deref())
                        .map(format_uptime)
                        .unwrap_or_else(|| "—".to_string()),
                ),
            ]
            .spacing(10)
            .wrap(),
        ]
        .spacing(14));

        let mut content = column![top_card].spacing(12);

        if let Some((mismatch_id, msg)) = &self.host_key_mismatch {
            if *mismatch_id == srv.id {
                content = content.push(
                    container(
                        row![
                            icons::render(
                                icons::ICON_SHIELD_ALERT,
                                18.0,
                                Color::from_rgb(0.98, 0.72, 0.25)
                            ),
                            column![
                                text(if ru {
                                    "SSH-ключ сервера изменился!"
                                } else {
                                    "Server SSH host key changed!"
                                })
                                .size(13)
                                .color(Color::from_rgb(0.98, 0.85, 0.55)),
                                text(msg).size(11).color(muted()),
                            ]
                            .spacing(2)
                            .width(Length::Fill),
                            button(
                                text(if ru {
                                    "Доверять новому ключу"
                                } else {
                                    "Trust New Key"
                                })
                                .size(12),
                            )
                            .padding([6, 12])
                            .style(button::danger)
                            .on_press(VpsMessage::TrustNewHostKey(srv.id)),
                        ]
                        .spacing(10)
                        .align_y(Alignment::Center),
                    )
                    .padding(12)
                    .width(Length::Fill)
                    .style(|_| container::Style {
                        background: Some(Background::Color(Color::from_rgb(0.22, 0.13, 0.10))),
                        border: Border {
                            color: Color::from_rgb(0.70, 0.35, 0.20),
                            width: 1.0,
                            radius: 8.0.into(),
                        },
                        ..Default::default()
                    }),
                );
            }
        }

        if let Some(logs_text) = &self.remote_logs {
            content = content.push(card_container(column![
                row![
                    text(if ru {
                        "Логи Xray на сервере (journalctl)"
                    } else {
                        "Remote Xray Logs (journalctl)"
                    })
                    .size(15),
                    Space::new().width(Length::Fill),
                    button(text(if ru { "Обновить логи" } else { "Refresh Logs" }).size(12))
                        .padding([6, 10])
                        .style(crate::dark_surface_button)
                        .on_press_maybe((!srv_busy).then_some(VpsMessage::FetchLogs(srv.id))),
                    button(text(if ru { "Закрыть" } else { "Close" }).size(12))
                        .padding([6, 10])
                        .style(crate::dark_surface_button)
                        .on_press(VpsMessage::CloseLogs),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                Space::new().height(8),
                container(
                    scrollable(
                        container(
                            text(logs_text)
                                .size(11)
                                .color(Color::from_rgb(0.78, 0.84, 0.92)),
                        )
                        .padding(iced::Padding {
                            top: 0.0,
                            right: 12.0,
                            bottom: 0.0,
                            left: 0.0,
                        }),
                    )
                    .id(self.remote_logs_scroll_id.clone())
                    .direction(scrollable::Direction::Vertical(
                        scrollable::Scrollbar::new().width(6).scroller_width(6),
                    ))
                    .height(180),
                )
                .padding(10)
                .width(Length::Fill)
                .style(|_| container::Style {
                    background: Some(Background::Color(Color::from_rgb(0.07, 0.08, 0.10))),
                    border: Border {
                        color: Color::from_rgb(0.18, 0.20, 0.24),
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    ..Default::default()
                }),
            ]));
        }

        if online && !xray_installed {
            let mut install_col = column![
                text(if ru {
                    "Xray-core ещё не установлен на этом сервере"
                } else {
                    "Xray-core is not installed on this server yet"
                })
                .size(15),
                Space::new().height(8),
                self.view_inbound_fields(ru, true),
                Space::new().height(10),
                row![
                    checkbox(self.form_bbr)
                        .label(if ru { "Включить TCP BBR" } else { "Enable TCP BBR" })
                        .on_toggle(VpsMessage::FormToggleBbr),
                    checkbox(self.form_firewall)
                        .label(if ru { "Открыть порт в UFW" } else { "Open port in UFW" })
                        .on_toggle(VpsMessage::FormToggleFirewall),
                    checkbox(self.form_add_to_client)
                        .label(if ru { "Добавить профиль в клиент" } else { "Add profile to client" })
                        .on_toggle(VpsMessage::FormToggleAddToClient),
                ]
                .spacing(14)
                .wrap(),
                Space::new().height(12),
                button(
                    text(if srv_busy {
                        if ru { "Установка..." } else { "Installing..." }
                    } else if ru {
                        "Установить и запустить Xray"
                    } else {
                        "Install & Start Xray"
                    })
                    .size(14),
                )
                .padding([10, 18])
                .style(button::primary)
                .on_press_maybe((!srv_busy).then_some(VpsMessage::DeployOnExisting(srv.id))),
            ]
            .spacing(4);

            if !self.deploy_logs.is_empty() {
                let log_lines = self.deploy_logs.join("\n");
                install_col = install_col.push(Space::new().height(10));
                install_col = install_col.push(
                    container(
                        scrollable(
                            text(log_lines)
                                .size(12)
                                .color(Color::from_rgb(0.75, 0.85, 0.92)),
                        )
                        .height(130),
                    )
                    .padding(10)
                    .width(Length::Fill)
                    .style(|_| container::Style {
                        background: Some(Background::Color(Color::from_rgb(0.07, 0.08, 0.10))),
                        border: Border {
                            color: Color::from_rgb(0.18, 0.20, 0.24),
                            width: 1.0,
                            radius: 6.0.into(),
                        },
                        ..Default::default()
                    }),
                );
            }

            content = content.push(card_container(install_col));
            return content.into();
        }

        let inbounds_header = row![
            text(if ru { "Inbounds (Подключения)" } else { "Inbounds" }).size(18),
            Space::new().width(Length::Fill),
            button(
                row![
                    icons::render(icons::ICON_PLUS, 13.0, Color::from_rgb(0.86, 0.90, 0.96)),
                    text(if self.show_add_inbound {
                        if ru { "Отмена" } else { "Cancel" }
                    } else if ru {
                        "Новый Inbound"
                    } else {
                        "New Inbound"
                    })
                    .size(12),
                ]
                .spacing(5)
                .align_y(Alignment::Center),
            )
            .padding([7, 12])
            .style(crate::dark_surface_button)
            .on_press(VpsMessage::ToggleAddInbound(!self.show_add_inbound)),
        ]
        .align_y(Alignment::Center);

        content = content.push(inbounds_header);

        if self.show_add_inbound {
            let editing_ib = self.editing_inbound_id;
            content = content.push(card_container(column![
                text(if editing_ib.is_some() {
                    if ru { "Редактировать Inbound (клиенты сохранятся)" } else { "Edit Inbound (clients preserved)" }
                } else if ru {
                    "Добавить новый Inbound на сервер"
                } else {
                    "Add New Inbound to Server"
                })
                .size(15),
                Space::new().height(8),
                self.view_inbound_fields(ru, editing_ib.is_none()),
                Space::new().height(10),
                row![
                    button(
                        text(if srv_busy {
                            if ru { "Применение..." } else { "Applying..." }
                        } else if editing_ib.is_some() {
                            if ru { "Сохранить и перезапустить" } else { "Save & Restart" }
                        } else if ru {
                            "Создать и применить"
                        } else {
                            "Create & Apply"
                        })
                        .size(13),
                    )
                    .padding([8, 16])
                    .style(button::primary)
                    .on_press_maybe((!srv_busy).then_some(match editing_ib {
                        Some(ib_id) => VpsMessage::UpdateInbound(srv.id, ib_id),
                        None => VpsMessage::CreateInbound(srv.id),
                    })),
                ],
            ]));
        }

        if srv.inbounds.is_empty() {
            content = content.push(card_container(
                text(if ru {
                    "На этом сервере пока нет инбаундов. Нажмите «Новый Inbound» или «Обновить»."
                } else {
                    "No inbounds yet. Click 'New Inbound' or 'Refresh'."
                })
                .size(13)
                .color(muted()),
            ));
        }

        for ib in &srv.inbounds {
            let sec_label = if ib.reality.is_some() {
                "REALITY"
            } else if ib.tls.is_some() {
                "TLS"
            } else {
                "Plain"
            };
            let sni = ib
                .reality
                .as_ref()
                .and_then(|r| r.server_names.first())
                .map(|s| s.as_str())
                .or_else(|| ib.tls.as_ref().map(|t| t.server_name.as_str()))
                .unwrap_or("—");

            let mut clients_col = column![].spacing(8);

            for cl in &ib.clients {
                let uri = build_client_uri(&srv.host, &srv.name, ib, cl);
                let node = to_proxy_node(&srv.host, &srv.name, ib, cl);
                let mut meta_parts = vec![
                    short_id(&cl.credential),
                    format!(
                        "↑ {} ↓ {}",
                        format_bytes(cl.up_bytes),
                        format_bytes(cl.down_bytes)
                    ),
                ];
                if let Some(lim) = cl.limit_gb {
                    if lim > 0 {
                        meta_parts.push(format!("{lim} GB"));
                    }
                }
                let mut is_expired = false;
                if let Some(exp) = cl.expire_at {
                    let days = (exp - Utc::now()).num_days();
                    if days < 0 {
                        is_expired = true;
                        meta_parts.push(if ru { "Истёк".to_string() } else { "Expired".to_string() });
                    } else {
                        meta_parts.push(if ru {
                            format!("{days} дн.")
                        } else {
                            format!("{days}d left")
                        });
                    }
                }
                let is_over_limit = cl
                    .limit_gb
                    .is_some_and(|l| l > 0 && (cl.up_bytes + cl.down_bytes) >= l * 1024 * 1024 * 1024);

                let cl_delete_ctrl: Element<'a, VpsMessage> =
                    if self.confirm_delete == Some(DeleteTarget::Client(srv.id, ib.id, cl.id)) {
                        row![
                            button(text(if ru { "Да" } else { "Yes" }).size(11))
                                .padding([4, 8])
                                .style(button::danger)
                                .on_press_maybe((!srv_busy).then_some(
                                    VpsMessage::ConfirmDelete(DeleteTarget::Client(srv.id, ib.id, cl.id))
                                )),
                            button(text(if ru { "Нет" } else { "No" }).size(11))
                                .padding([4, 8])
                                .style(crate::dark_surface_button)
                                .on_press(VpsMessage::CancelDelete),
                        ]
                        .spacing(4)
                        .into()
                    } else {
                        crate::icon_tooltip(
                            button(icons::render(
                                icons::ICON_TRASH,
                                15.0,
                                Color::from_rgb(0.70, 0.74, 0.80),
                            ))
                            .padding([7, 8])
                            .style(crate::subtle_danger_button)
                            .on_press_maybe((!srv_busy).then_some(VpsMessage::RequestDelete(
                                DeleteTarget::Client(srv.id, ib.id, cl.id),
                            ))),
                            if ru { "Удалить" } else { "Delete" },
                        )
                    };

                let status_txt = if !cl.enabled {
                    if ru { "Отключён" } else { "Disabled" }
                } else if is_expired || is_over_limit {
                    if ru { "Лимит/Истёк" } else { "Limit/Expired" }
                } else if ru {
                    "Активен"
                } else {
                    "Active"
                };

                let is_conn_open = self
                    .connection_preview
                    .as_ref()
                    .is_some_and(|p| p.client_id == cl.id);

                let dot_color = if cl.enabled && !is_expired && !is_over_limit {
                    Color::from_rgb(0.35, 0.83, 0.51)
                } else if is_expired || is_over_limit {
                    Color::from_rgb(0.92, 0.38, 0.38)
                } else {
                    Color::from_rgb(0.50, 0.54, 0.62)
                };

                let mut client_col = column![
                    row![
                        text("●").size(11).color(dot_color),
                        column![
                            row![
                                text(&cl.name).size(14),
                                text(status_txt).size(11).color(dot_color),
                            ]
                            .spacing(8)
                            .align_y(Alignment::Center),
                            text(meta_parts.join("  •  ")).size(12).color(muted()),
                        ]
                        .spacing(3)
                        .width(Length::Fill),
                        crate::icon_tooltip(
                            button(icons::render(
                                icons::ICON_QR,
                                15.0,
                                if is_conn_open {
                                    Color::WHITE
                                } else {
                                    Color::from_rgb(0.86, 0.90, 0.96)
                                },
                            ))
                            .padding([7, 9])
                            .style(move |t, st| {
                                if is_conn_open {
                                    selected_chip_button(t, st)
                                } else {
                                    crate::dark_surface_button(t, st)
                                }
                            })
                            .on_press(VpsMessage::ToggleClientConnection {
                                client_id: cl.id,
                                uri,
                                node,
                            }),
                            if ru { "Подключение и QR" } else { "Connection & QR" },
                        ),
                        button(
                            text(if cl.enabled {
                                if ru { "Пауза" } else { "Disable" }
                            } else if ru {
                                "Вкл"
                            } else {
                                "Enable"
                            })
                            .size(12),
                        )
                        .padding([6, 10])
                        .style(crate::dark_surface_button)
                        .on_press_maybe((!srv_busy).then_some(
                            VpsMessage::ToggleClientEnabled(srv.id, ib.id, cl.id)
                        )),
                        cl_delete_ctrl,
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                ]
                .spacing(6);

                if let Some(preview) = &self.connection_preview {
                    if preview.client_id == cl.id {
                        client_col = client_col.push(Space::new().height(8));
                        client_col = client_col.push(
                            container(
                                row![
                                    container(
                                        svg(svg::Handle::from_memory(preview.qr_svg.clone()))
                                            .width(150)
                                            .height(150)
                                    )
                                    .padding(6)
                                    .style(|_| container::Style {
                                        background: Some(Background::Color(Color::WHITE)),
                                        border: Border {
                                            color: Color::from_rgb(0.25, 0.28, 0.34),
                                            width: 1.0,
                                            radius: 6.0.into(),
                                        },
                                        ..Default::default()
                                    }),
                                    column![
                                        text(if ru {
                                            "Параметры подключения"
                                        } else {
                                            "Connection Options"
                                        })
                                        .size(13),
                                        container(
                                            text(&preview.uri)
                                                .size(11)
                                                .wrapping(text::Wrapping::Glyph)
                                                .color(Color::from_rgb(0.72, 0.78, 0.86)),
                                        )
                                        .padding(8)
                                        .width(Length::Fill)
                                        .clip(true)
                                        .style(|_| container::Style {
                                            background: Some(Background::Color(Color::from_rgb(
                                                0.06, 0.07, 0.09
                                            ))),
                                            border: Border {
                                                color: Color::from_rgb(0.16, 0.18, 0.22),
                                                width: 1.0,
                                                radius: 4.0.into(),
                                            },
                                            ..Default::default()
                                        }),
                                        row![
                                            button(
                                                row![
                                                    icons::render(
                                                        icons::ICON_COPY,
                                                        13.0,
                                                        Color::from_rgb(0.86, 0.90, 0.96),
                                                    ),
                                                    text(if ru {
                                                        "Копировать ссылку"
                                                    } else {
                                                        "Copy Link"
                                                    })
                                                    .size(12),
                                                ]
                                                .spacing(6)
                                                .align_y(Alignment::Center),
                                            )
                                            .padding([7, 12])
                                            .style(crate::dark_surface_button)
                                            .on_press(VpsMessage::CopyClientUri(
                                                preview.uri.clone()
                                            )),
                                            button(
                                                text(if ru {
                                                    "В мой клиент"
                                                } else {
                                                    "Add to Client"
                                                })
                                                .size(12),
                                            )
                                            .padding([7, 12])
                                            .style(button::primary)
                                            .on_press(VpsMessage::AddClientToLocal(
                                                preview.node.clone()
                                            )),
                                            button(
                                                text(if ru { "Закрыть" } else { "Close" }).size(12),
                                            )
                                            .padding([7, 10])
                                            .style(crate::dark_surface_button)
                                            .on_press(VpsMessage::CloseConnectionPreview),
                                        ]
                                        .spacing(6)
                                        .wrap(),
                                    ]
                                    .spacing(8)
                                    .width(Length::Fill),
                                ]
                                .spacing(14)
                                .align_y(Alignment::Start),
                            )
                            .padding(12)
                            .width(Length::Fill)
                            .style(|_| container::Style {
                                background: Some(Background::Color(Color::from_rgb(
                                    0.07, 0.08, 0.11
                                ))),
                                border: Border {
                                    color: Color::from_rgb(0.20, 0.24, 0.32),
                                    width: 1.0,
                                    radius: 6.0.into(),
                                },
                                ..Default::default()
                            }),
                        );
                    }
                }

                let client_row = container(client_col)
                .padding([8, 12])
                .width(Length::Fill)
                .style(move |_| container::Style {
                    background: Some(Background::Color(if is_conn_open {
                        Color::from_rgb(0.14, 0.17, 0.24)
                    } else {
                        Color::from_rgb(0.125, 0.135, 0.17)
                    })),
                    border: Border {
                        color: if is_conn_open {
                            Color::from_rgb(0.30, 0.42, 1.0)
                        } else {
                            Color::from_rgb(0.20, 0.23, 0.29)
                        },
                        width: 1.0,
                        radius: 8.0.into(),
                    },
                    ..Default::default()
                });

                clients_col = clients_col.push(client_row);
            }

            let ib_id = ib.id;
            let input_val = self
                .new_client_names
                .get(&ib_id)
                .map(|s| s.as_str())
                .unwrap_or("");
            let limit_val = self
                .new_client_limits
                .get(&ib_id)
                .map(|s| s.as_str())
                .unwrap_or("");
            let days_val = self
                .new_client_days
                .get(&ib_id)
                .map(|s| s.as_str())
                .unwrap_or("");

            let add_client_row = row![
                text_input(
                    if ru { "Имя клиента" } else { "Client name" },
                    input_val,
                )
                .on_input(move |v| VpsMessage::NewClientNameChanged(ib_id, v))
                .padding(9)
                .width(Length::Fill),
                text_input("GB", limit_val)
                    .on_input(move |v| VpsMessage::NewClientLimitChanged(ib_id, v))
                    .padding(9)
                    .width(64),
                text_input(if ru { "Дн." } else { "Days" }, days_val)
                    .on_input(move |v| VpsMessage::NewClientDaysChanged(ib_id, v))
                    .padding(9)
                    .width(64),
                button(
                    row![
                        icons::render(icons::ICON_PLUS, 14.0, Color::WHITE),
                        text(if ru { "Добавить" } else { "Add" }).size(13),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding([9, 14])
                .style(button::primary)
                .on_press_maybe((!srv_busy).then_some(VpsMessage::AddClient(srv.id, ib_id))),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            let ib_delete_ctrl: Element<'a, VpsMessage> =
                if self.confirm_delete == Some(DeleteTarget::Inbound(srv.id, ib.id)) {
                    row![
                        button(text(if ru { "Удалить?" } else { "Confirm" }).size(11))
                            .padding([5, 8])
                            .style(button::danger)
                            .on_press_maybe((!srv_busy).then_some(
                                VpsMessage::ConfirmDelete(DeleteTarget::Inbound(srv.id, ib.id))
                            )),
                        button(text(if ru { "Отмена" } else { "Cancel" }).size(11))
                            .padding([5, 8])
                            .style(crate::dark_surface_button)
                            .on_press(VpsMessage::CancelDelete),
                    ]
                    .spacing(4)
                    .into()
                } else {
                    crate::icon_tooltip(
                        button(icons::render(
                            icons::ICON_TRASH,
                            15.0,
                            Color::from_rgb(0.70, 0.74, 0.80),
                        ))
                        .padding([6, 8])
                        .style(crate::subtle_danger_button)
                        .on_press_maybe((!srv_busy).then_some(VpsMessage::RequestDelete(
                            DeleteTarget::Inbound(srv.id, ib.id),
                        ))),
                        if ru { "Удалить Inbound" } else { "Delete Inbound" },
                    )
                };

            let mut ib_header_row = row![
                badge_container(ib.protocol.to_string()),
                badge_container(sec_label.to_string()),
                text(format!(":{}", ib.port)).size(15),
                text(format!("SNI: {sni}")).size(12).color(muted()),
                Space::new().width(Length::Fill),
                button(text(if ru { "Изменить" } else { "Edit" }).size(12))
                    .padding([6, 10])
                    .style(crate::dark_surface_button)
                    .on_press_maybe((!srv_busy).then_some(VpsMessage::EditInbound(srv.id, ib.id))),
            ]
            .spacing(6)
            .align_y(Alignment::Center);

            if let Some(r) = &ib.reality {
                let pbk = r.public_key.clone();
                ib_header_row = ib_header_row
                    .push(
                        crate::icon_tooltip(
                            button(text("pbk").size(11))
                                .padding([6, 9])
                                .style(crate::dark_surface_button)
                                .on_press(VpsMessage::CopyClientUri(pbk)),
                            if ru { "Копировать Public Key" } else { "Copy Public Key" },
                        ),
                    )
                    .push(
                        button(text(if ru { "Новые ключи" } else { "Rotate Keys" }).size(11))
                            .padding([6, 9])
                            .style(crate::dark_surface_button)
                            .on_press_maybe(
                                (!srv_busy)
                                    .then_some(VpsMessage::RegenerateRealityKeys(srv.id, ib.id)),
                            ),
                    );
            }
            ib_header_row = ib_header_row.push(ib_delete_ctrl);

            let ib_card = card_container(column![
                ib_header_row,
                card_divider(),
                clients_col,
                card_divider(),
                add_client_row,
            ]
            .spacing(12));

            content = content.push(ib_card);
        }

        content.into()
    }
}

fn parse_port(raw: &str, ru: bool) -> Result<u16, String> {
    let p = raw.parse::<u16>().map_err(|_| {
        if ru {
            format!("Некорректный порт: «{raw}» (допустимо 1–65535)")
        } else {
            format!("Invalid port: '{raw}' (expected 1–65535)")
        }
    })?;
    if p == 0 {
        return Err(if ru {
            "Порт не может быть равен 0".to_string()
        } else {
            "Port cannot be 0".to_string()
        });
    }
    Ok(p)
}

fn metric_box<'a>(label: &'a str, value: String) -> Element<'a, VpsMessage> {
    container(
        column![
            text(label)
                .size(11)
                .color(Color::from_rgb(0.55, 0.60, 0.68)),
            text(value).size(14).wrapping(text::Wrapping::None),
        ]
        .spacing(2),
    )
    .padding([8, 12])
    .width(145)
    .height(54)
    .clip(true)
    .style(|_| container::Style {
        background: Some(Background::Color(Color::from_rgb(0.105, 0.115, 0.15))),
        border: Border {
            color: Color::from_rgb(0.20, 0.23, 0.29),
            width: 1.0,
            radius: 6.0.into(),
        },
        ..Default::default()
    })
    .into()
}

fn card_container<'a>(
    inner: impl Into<Element<'a, VpsMessage>>,
) -> Element<'a, VpsMessage> {
    container(inner)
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
        })
        .into()
}

fn card_divider<'a>() -> Element<'a, VpsMessage> {
    container(Space::new().height(1))
        .width(Length::Fill)
        .style(|_| container::Style {
            background: Some(Background::Color(Color::from_rgb(0.19, 0.22, 0.28))),
            ..Default::default()
        })
        .into()
}

fn badge_container<'a>(label: String) -> Element<'a, VpsMessage> {
    container(
        text(label)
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
    })
    .into()
}

fn selected_chip_button(theme: &iced::Theme, status: button::Status) -> button::Style {
    let mut style = button::primary(theme, status);
    style.text_color = Color::from_rgb(0.95, 0.97, 1.0);
    style.border = Border {
        color: Color::from_rgb(0.30, 0.42, 1.0),
        width: 1.0,
        radius: 6.0.into(),
    };
    style.background = Some(Background::Color(match status {
        button::Status::Hovered => Color::from_rgb(0.17, 0.21, 0.30),
        button::Status::Pressed => Color::from_rgb(0.12, 0.15, 0.22),
        _ => Color::from_rgb(0.14, 0.17, 0.24),
    }));
    style
}

fn muted() -> Color {
    Color::from_rgb(0.56, 0.61, 0.69)
}

fn short_id(s: &str) -> String {
    if s.len() > 14 {
        format!("{}…{}", &s[..8], &s[s.len() - 4..])
    } else {
        s.to_string()
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn format_uptime(raw: &str) -> String {
    raw.replace(" weeks", "w")
        .replace(" week", "w")
        .replace(" days", "d")
        .replace(" day", "d")
        .replace(" hours", "h")
        .replace(" hour", "h")
        .replace(" minutes", "m")
        .replace(" minute", "m")
        .replace(',', "")
}

fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            return std::path::PathBuf::from(home)
                .join(rest)
                .to_string_lossy()
                .to_string();
        }
    }
    path.to_string()
}

#[test]
fn retry_keeps_deployment_and_form_until_persisted() {
    let id = Uuid::new_v4();
    let mut panel = VpsPanelState {
        deployed_new_server: Some(id), show_wizard: true,
        form_password: "test".into(), deploy_logs: vec!["done".into()],
        ..Default::default()
    };
    for _ in 0..2 {
        panel.deployment_save_result(false);
        assert!(panel.deployment_unsaved && panel.show_wizard);
        assert_eq!(panel.deployed_new_server, Some(id));
        assert_eq!(panel.form_password, "test");
        assert_eq!(panel.deploy_logs.len(), 1);
    }
    panel.deployment_save_result(true);
    assert!(!panel.deployment_unsaved && !panel.show_wizard);
    assert!(panel.form_password.is_empty());
    assert_eq!(panel.selected_server_id, Some(id));
}
