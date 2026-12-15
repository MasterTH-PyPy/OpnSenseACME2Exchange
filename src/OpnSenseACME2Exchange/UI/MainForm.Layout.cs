using static OpnSenseACME2Exchange.UI.UiKit;

namespace OpnSenseACME2Exchange.UI;

partial class MainForm
{
    // Grundgerüst
    private TabControl _tabs = null!;
    private TabPage _pageOpn = null!, _pageHaproxy = null!, _pageExchange = null!, _pageRun = null!, _pageLog = null!;
    private ToolStripStatusLabel _status = null!, _statusNext = null!;
    private ToolStripProgressBar _progress = null!;
    private ToolStripStatusLabel _statusConn = null!;
    private System.Windows.Forms.Timer _statusTimer = null!, _logTimer = null!;
    private TabPage _pageService = null!;

    // OPNsense
    private DataGridView _gridNodes = null!;
    private TextBox _txtSshUser = null!, _txtSshPassword = null!, _txtKeyPath = null!, _txtKeyPassphrase = null!, _txtHaproxyPath = null!;
    private RadioButton _rbSshPassword = null!, _rbSshKey = null!;
    private CheckBox _chkSudo = null!, _chkPreferMaster = null!;
    private NumericUpDown _numSshTimeout = null!;
    private Button _btnTestNodes = null!, _btnResetHostKey = null!;

    // HAProxy / Zertifikat
    private Button _btnReadHaproxy = null!, _btnResolveCert = null!;
    private Label _lblHaproxySource = null!;
    private CheckBox _chkAllSections = null!;
    private ListBox _lstSections = null!;
    private TextBox _txtSection = null!, _txtAdditionalNames = null!, _txtCertInfo = null!;
    private ComboBox _cmbHostname = null!;
    private ListView _lvCandidates = null!;

    // Exchange
    private DataGridView _gridServers = null!;
    private Button _btnDiscover = null!, _btnTestServers = null!;
    private RadioButton _rbExCurrentUser = null!, _rbExOtherUser = null!;
    private TextBox _txtExUser = null!, _txtExPassword = null!;
    private ComboBox _cmbExAuth = null!;
    private CheckBox _chkIis = null!, _chkSmtp = null!, _chkImap = null!, _chkPop = null!;
    private CheckBox _chkExportable = null!, _chkVerify = null!, _chkIisReset = null!, _chkRemoveOld = null!, _chkAutoDiscover = null!,
        _chkCheckUrls = null!, _chkDeployDespite = null!;
    private TextBox _txtAcceptedHosts = null!;
    private Button _btnCheckUrls = null!;

    // Ausführung
    private Button _btnDryRun = null!, _btnRunNow = null!, _btnCancel = null!;
    private CheckBox _chkAuto = null!, _chkAutoDryRun = null!;
    private DateTimePicker _dtpAutoTime = null!;
    private Label _lblNextRun = null!, _lblLastRun = null!, _lblRetry = null!, _lblRunCert = null!;
    private DataGridView _gridResults = null!;

    // Log
    private ListBox _lstLogFiles = null!;
    private TextBox _txtLog = null!, _txtLogDir = null!;
    private NumericUpDown _numRetain = null!;
    private CheckBox _chkDebug = null!, _chkAutoScroll = null!;

    private Button _btnSave = null!;

    // Dienst
    private TextBox _txtServiceHost = null!, _txtSvcAccount = null!, _txtSvcPassword = null!, _txtSvcAccess = null!, _txtSvcLog = null!;
    private Button _btnConnect = null!, _btnSvcInstall = null!, _btnSvcUpdate = null!, _btnSvcStart = null!, _btnSvcStop = null!,
        _btnSvcUninstall = null!, _btnSvcAccess = null!;
    private Label _lblConn = null!, _lblSvcInstalled = null!;
    private SplitContainer _splitHaproxy = null!, _splitLog = null!;

    private void BuildUi()
    {
        Text = $"OpnSenseACME2Exchange {Program.Version}";
        Icon = AppIcon();
        Font = new Font("Segoe UI", 9F);
        BackColor = SystemColors.Control;
        StartPosition = FormStartPosition.CenterScreen;
        Size = new Size(1180, 800);
        MinimumSize = new Size(1000, 680);

        _tabs = new TabControl { Dock = DockStyle.Fill, Padding = new Point(12, 4) };
        _pageOpn = new TabPage("OPNsense") { Padding = new Padding(8), UseVisualStyleBackColor = true };
        _pageHaproxy = new TabPage("HAProxy / Zertifikat") { Padding = new Padding(8), UseVisualStyleBackColor = true };
        _pageExchange = new TabPage("Exchange") { Padding = new Padding(8), UseVisualStyleBackColor = true };
        _pageRun = new TabPage("Ausführung") { Padding = new Padding(8), UseVisualStyleBackColor = true };
        _pageLog = new TabPage("Log") { Padding = new Padding(8), UseVisualStyleBackColor = true };
        _pageService = new TabPage("Dienst") { Padding = new Padding(8), UseVisualStyleBackColor = true };
        _tabs.TabPages.AddRange(new[] { _pageOpn, _pageHaproxy, _pageExchange, _pageRun, _pageLog, _pageService });

        BuildOpnSensePage();
        BuildHaproxyPage();
        BuildExchangePage();
        BuildRunPage();
        BuildLogPage();
        BuildServicePage();

        // Fußzeile
        _btnSave = Btn("Konfiguration im Dienst speichern", async (_, _) => await SaveConfigAsync(showMessage: true));
        var footer = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            FlowDirection = FlowDirection.RightToLeft,
            AutoSize = true,
            Padding = new Padding(6, 4, 6, 4)
        };
        footer.Controls.Add(_btnSave);

        var strip = new StatusStrip { SizingGrip = true };
        _status = new ToolStripStatusLabel("Bereit") { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
        _statusNext = new ToolStripStatusLabel("Auto-Modus aus");
        _statusConn = new ToolStripStatusLabel("Dienst: nicht verbunden") { BorderSides = ToolStripStatusLabelBorderSides.Left };
        _progress = new ToolStripProgressBar { Style = ProgressBarStyle.Marquee, MarqueeAnimationSpeed = 0, Visible = false, Width = 140 };
        strip.Items.AddRange(new ToolStripItem[] { _status, _progress, _statusNext, _statusConn });

        Controls.Add(_tabs);
        Controls.Add(footer);
        Controls.Add(strip);

        _statusTimer = new System.Windows.Forms.Timer { Interval = 2000 };
        _statusTimer.Tick += async (_, _) => await PollStatusAsync();
        _logTimer = new System.Windows.Forms.Timer { Interval = 1500 };
        _logTimer.Tick += async (_, _) => await PollLogAsync();
    }

    private void BuildOpnSensePage()
    {
        _gridNodes = Grid();
        _gridNodes.AllowUserToAddRows = true;
        _gridNodes.AllowUserToDeleteRows = true;
        _gridNodes.Columns.Add(Col("Name", "Name", 18));
        _gridNodes.Columns.Add(Col("Host", "Host / IP", 22));
        _gridNodes.Columns.Add(Col("Port", "Port", 7));
        _gridNodes.Columns.Add(Col("HostKey", "SSH-Hostkey (SHA256)", 30, readOnly: true));
        _gridNodes.Columns.Add(Col("Status", "Status", 40, readOnly: true));
        ShowFullTextOnDoubleClick(_gridNodes, this);

        _btnTestNodes = Btn("Verbindung testen", async (_, _) => await TestNodesAsync());
        _btnResetHostKey = Btn("Hostkey der Auswahl zurücksetzen", async (_, _) => await ResetHostKeysAsync());
        var nodePanel = new TableLayoutPanel { ColumnCount = 1, RowCount = 2 };
        nodePanel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        nodePanel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        nodePanel.Controls.Add(_gridNodes, 0, 0);
        nodePanel.Controls.Add(Flow(_btnTestNodes, _btnResetHostKey,
            Lbl("Beide Cluster-Knoten eintragen – der CARP-Master wird automatisch bevorzugt, fällt er aus, übernimmt der andere.")), 0, 1);
        var grpNodes = Grp("Firewall-Cluster (OPNsense-Knoten)", nodePanel, DockStyle.Fill);

        _txtSshUser = Txt(200);
        _rbSshPassword = new RadioButton { Text = "Passwort", AutoSize = true, Checked = true };
        _rbSshKey = new RadioButton { Text = "Private Key", AutoSize = true };
        _rbSshPassword.CheckedChanged += (_, _) => UpdateSshAuthUi();
        _txtSshPassword = Txt(200, password: true);
        _txtKeyPath = Txt(380);
        var btnKey = Btn("…", (_, _) =>
        {
            using var dlg = new OpenFileDialog { Title = "SSH-Private-Key wählen", Filter = "Alle Dateien|*.*" };
            if (dlg.ShowDialog(this) == DialogResult.OK) _txtKeyPath.Text = dlg.FileName;
        });
        _txtKeyPassphrase = Txt(200, password: true);
        _chkSudo = Chk("Befehle mit sudo ausführen (wenn nicht root)");
        _chkPreferMaster = Chk("CARP-Master bevorzugen");
        _txtHaproxyPath = Txt(380);
        _numSshTimeout = new NumericUpDown { Minimum = 5, Maximum = 300, Width = 70 };

        var auth = Rows(
            ("Benutzer:", _txtSshUser),
            ("Anmeldung:", Flow(_rbSshPassword, _rbSshKey)),
            ("Passwort:", _txtSshPassword),
            ("Key-Datei:", Flow(_txtKeyPath, btnKey, Lbl("(Pfad auf dem Dienst-Rechner, lesbar für das Dienstkonto)"))),
            ("Key-Passphrase:", _txtKeyPassphrase),
            ("", Flow(_chkSudo, _chkPreferMaster)),
            ("HAProxy-Konfiguration:", _txtHaproxyPath),
            ("Timeout (s):", _numSshTimeout));
        var grpAuth = Grp("SSH-Anmeldung", auth);

        _pageOpn.Controls.Add(grpNodes);
        _pageOpn.Controls.Add(grpAuth);
    }

    private void BuildHaproxyPage()
    {
        _btnReadHaproxy = Btn("HAProxy-Konfiguration einlesen", async (_, _) => await ReadHaproxyAsync());
        _lblHaproxySource = Lbl("Noch nicht eingelesen.");
        _chkAllSections = Chk("alle Abschnitte anzeigen");
        _chkAllSections.CheckedChanged += (_, _) => FillSectionList();
        var top = Flow(_btnReadHaproxy, _chkAllSections, _lblHaproxySource);
        top.Dock = DockStyle.Top;

        _lstSections = new ListBox { Dock = DockStyle.Fill, IntegralHeight = false };
        _lstSections.SelectedIndexChanged += (_, _) => OnSectionSelected();
        _txtSection = new TextBox
        {
            Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both,
            WordWrap = false, Font = MonoFont, BackColor = SystemColors.Window
        };
        var split = _splitHaproxy = new SplitContainer { Dock = DockStyle.Fill, FixedPanel = FixedPanel.Panel1 };
        split.Panel1.Controls.Add(Grp("Abschnitte (Frontends)", _lstSections, DockStyle.Fill));
        split.Panel2.Controls.Add(Grp("Konfiguration des Abschnitts", _txtSection, DockStyle.Fill));

        _cmbHostname = new ComboBox { Width = 300, DropDownStyle = ComboBoxStyle.DropDown };
        _txtAdditionalNames = Txt(420);
        _btnResolveCert = Btn("Zertifikat ermitteln", async (_, _) => await ResolveCertificateAsync());

        _lvCandidates = new ListView
        {
            View = View.Details, FullRowSelect = true, GridLines = true, Height = 120, Dock = DockStyle.Top, HideSelection = false
        };
        _lvCandidates.Columns.Add("Datei auf der OPNsense", 300);
        _lvCandidates.Columns.Add("Zertifikat / Namen", 380);
        _lvCandidates.Columns.Add("gültig bis", 120);
        _lvCandidates.Columns.Add("passt", 60);
        _lvCandidates.Columns.Add("Hinweis", 200);

        _txtCertInfo = new TextBox
        {
            Dock = DockStyle.Top, Multiline = true, ReadOnly = true, Height = 110, Font = MonoFont,
            ScrollBars = ScrollBars.Vertical, BackColor = SystemColors.Window
        };

        var form = Rows(
            ("Exchange-Hostname (extern):", _cmbHostname),
            ("Weitere Pflichtnamen:", Flow(_txtAdditionalNames, Lbl("(kommagetrennt, z.B. autodiscover.domain.de)"))),
            ("", _btnResolveCert));
        var certPanel = new Panel { Dock = DockStyle.Bottom, Height = 330 };
        var inner = new Panel { Dock = DockStyle.Fill };
        inner.Controls.Add(_txtCertInfo);
        inner.Controls.Add(_lvCandidates);
        form.Dock = DockStyle.Top;
        inner.Controls.Add(form);
        // Reihenfolge der Dock=Top-Controls: zuletzt hinzugefügt liegt oben
        certPanel.Controls.Add(Grp("Zertifikat für Exchange", inner, DockStyle.Fill));

        _pageHaproxy.Controls.Add(split);
        _pageHaproxy.Controls.Add(certPanel);
        _pageHaproxy.Controls.Add(top);
    }

    private void BuildExchangePage()
    {
        _gridServers = Grid();
        _gridServers.AllowUserToAddRows = true;
        _gridServers.AllowUserToDeleteRows = true;
        _gridServers.Columns.Add(new DataGridViewCheckBoxColumn { Name = "Enabled", HeaderText = "Aktiv", FillWeight = 6 });
        _gridServers.Columns.Add(Col("Name", "Name", 12));
        _gridServers.Columns.Add(Col("Fqdn", "FQDN", 22));
        _gridServers.Columns.Add(Col("Version", "Version", 14, readOnly: true));
        _gridServers.Columns.Add(Col("Dag", "DAG", 9, readOnly: true));
        _gridServers.Columns.Add(Col("Site", "Site", 10, readOnly: true));
        _gridServers.Columns.Add(Col("Uri", "Remote-PowerShell", 18, readOnly: true));
        _gridServers.Columns.Add(Col("Cert", "Aktuelles IIS-Zertifikat", 24, readOnly: true));
        _gridServers.Columns.Add(Col("Urls", "URL-Prüfung", 18, readOnly: true));
        _gridServers.Columns.Add(Col("Status", "Status", 30, readOnly: true));
        WireServerGrid();

        _btnDiscover = Btn("Exchange-Server aus AD ermitteln", async (_, _) => await DiscoverServersAsync());
        _btnTestServers = Btn("Verbindung testen (Auswahl / alle)", async (_, _) => await TestServersAsync());
        _btnCheckUrls = Btn("URLs prüfen …", async (_, _) => await CheckUrlsAsync());
        var gridPanel = new TableLayoutPanel { ColumnCount = 1, RowCount = 2 };
        gridPanel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        gridPanel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        gridPanel.Controls.Add(Flow(_btnDiscover, _btnTestServers, _btnCheckUrls), 0, 0);
        gridPanel.Controls.Add(_gridServers, 0, 1);
        var grpServers = Grp("Exchange-Server im Cluster", gridPanel, DockStyle.Fill);

        _rbExCurrentUser = new RadioButton { Text = "Dienstkonto (Kerberos)", AutoSize = true, Checked = true };
        _rbExOtherUser = new RadioButton { Text = "Anderes Konto:", AutoSize = true };
        _rbExCurrentUser.CheckedChanged += (_, _) => UpdateExchangeAuthUi();
        _txtExUser = Txt(220);
        _txtExUser.PlaceholderText = "DOMÄNE\\benutzer";
        _txtExPassword = Txt(200, password: true);
        _cmbExAuth = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 120 };
        _cmbExAuth.Items.AddRange(new object[] { "Kerberos", "Negotiate", "Default" });

        var auth = Rows(
            ("Konto:", Flow(_rbExCurrentUser, _rbExOtherUser)),
            ("Benutzer:", _txtExUser),
            ("Passwort:", _txtExPassword),
            ("Authentifizierung:", _cmbExAuth));

        _chkIis = Chk("IIS");
        _chkSmtp = Chk("SMTP");
        _chkImap = Chk("IMAP");
        _chkPop = Chk("POP");
        _chkExportable = Chk("Private Key auf Exchange exportierbar");
        _chkVerify = Chk("Nach dem Tausch per TLS prüfen (inkl. Selbstheilung)");
        _chkIisReset = Chk("Bei Abweichung iisreset /noforce ausführen");
        _chkRemoveOld = Chk("Ersetztes altes Zertifikat entfernen");
        _chkAutoDiscover = Chk("Vor jedem Lauf mit dem AD abgleichen");
        _chkCheckUrls = Chk("Exchange-URLs gegen das Zertifikat prüfen");
        _chkDeployDespite = Chk("Bei URL-Abweichungen trotzdem tauschen");
        var tips = new ToolTip { AutoPopDelay = 15000 };
        tips.SetToolTip(_chkAutoDiscover, "Neue Exchange-Server werden übernommen und aktiviert (Edge nicht), nicht mehr vorhandene übersprungen und gemeldet.");
        tips.SetToolTip(_chkCheckUrls, "Interne/externe URLs von OWA, ECP, EWS, OAB, ActiveSync, MAPI, Outlook Anywhere und Autodiscover (SCP) gegen die Namen im Zertifikat prüfen – nur lesend.");
        tips.SetToolTip(_chkDeployDespite, "Ohne diese Option wird auf Servern mit URL-Abweichungen nicht getauscht (Warnung im Ergebnis).");
        tips.SetToolTip(_chkVerify, "Per TLS prüfen, welches Zertifikat IIS tatsächlich ausliefert; bei Abweichung wird neu gebunden.");
        tips.SetToolTip(_chkRemoveOld, "Nur eindeutige Vorgänger: gleicher Name, nicht selbstsigniert, keine weiteren Dienste gebunden.");
        _txtAcceptedHosts = Txt(320);
        _txtAcceptedHosts.PlaceholderText = "bewusst nicht im Zertifikat, z.B. *.corp.local (kommagetrennt)";
        var opts = Rows(
            ("Dienste:", Flow(_chkIis, _chkSmtp, _chkImap, _chkPop)),
            ("", _chkExportable),
            ("", _chkVerify),
            ("", _chkIisReset),
            ("", _chkRemoveOld),
            ("", _chkAutoDiscover),
            ("", _chkCheckUrls),
            ("", _chkDeployDespite),
            ("Akzeptierte Hosts:", _txtAcceptedHosts));

        var bottom = new TableLayoutPanel { ColumnCount = 2, Dock = DockStyle.Bottom, AutoSize = true };
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 45));
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 55));
        var gA = Grp("Anmeldung an Exchange", auth);
        var gO = Grp("Optionen", opts);
        bottom.Controls.Add(gA, 0, 0);
        bottom.Controls.Add(gO, 1, 0);

        _pageExchange.Controls.Add(grpServers);
        _pageExchange.Controls.Add(bottom);
    }

    private void BuildRunPage()
    {
        _btnDryRun = Btn("Prüfen (Dry-Run)", async (_, _) => await StartRunAsync(dryRun: true), 170);
        _btnRunNow = Btn("Jetzt austauschen", async (_, _) => await StartRunAsync(dryRun: false), 170);
        _btnCancel = Btn("Abbrechen", async (_, _) => await CancelAsync(), 110);
        _btnCancel.Enabled = false;
        _btnRunNow.Font = BoldFont;

        _chkAuto = Chk("Täglich automatisch um");
        _dtpAutoTime = new DateTimePicker { Format = DateTimePickerFormat.Custom, CustomFormat = "HH:mm", ShowUpDown = true, Width = 70 };
        _chkAutoDryRun = Chk("nur Dry-Run");
        var btnAutoSave = Btn("Übernehmen", async (_, _) => await SaveConfigAsync(showMessage: false));
        _lblNextRun = Lbl("–");
        _lblLastRun = Lbl("–");
        _lblRetry = Lbl("");

        var auto = Rows(
            ("", Flow(_chkAuto, _dtpAutoTime, _chkAutoDryRun, btnAutoSave)),
            ("Nächster Lauf:", _lblNextRun),
            ("Letzter Lauf:", _lblLastRun),
            ("", _lblRetry),
            ("", Lbl("Der Zeitplan läuft im Windows-Dienst – die GUI muss dafür nicht geöffnet sein. " +
                     "Scheitert ein geplanter Lauf, wiederholt der Dienst ihn bis zu 3× stündlich.")));

        var grpAction = Grp("Manuell (führt der Dienst aus)", Flow(_btnDryRun, _btnRunNow, _btnCancel));
        var grpAuto = Grp("Automatik", auto);

        _lblRunCert = Lbl("");
        _lblRunCert.Dock = DockStyle.Top;
        _lblRunCert.Padding = new Padding(2, 4, 2, 4);
        _gridResults = Grid();
        _gridResults.ReadOnly = true;
        _gridResults.AllowUserToAddRows = false;
        _gridResults.Columns.Add(Col("Server", "Server", 14));
        _gridResults.Columns.Add(Col("Action", "Aktion", 18));
        _gridResults.Columns.Add(Col("Outcome", "Ergebnis", 10));
        _gridResults.Columns.Add(Col("Details", "Details", 58));
        _gridResults.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
        _gridResults.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells;
        _gridResults.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && _gridResults.Rows[e.RowIndex].Tag is Core.Engine.ServerRunResult sr) ShowRunUrlFindings(sr);
        };
        var resPanel = new Panel { Dock = DockStyle.Fill };
        resPanel.Controls.Add(_gridResults);
        resPanel.Controls.Add(_lblRunCert);
        var grpRes = Grp("Ergebnis (live während des Laufs)", resPanel, DockStyle.Fill);

        _pageRun.Controls.Add(grpRes);
        _pageRun.Controls.Add(grpAuto);
        _pageRun.Controls.Add(grpAction);
    }

    private void BuildLogPage()
    {
        _lstLogFiles = new ListBox { Dock = DockStyle.Fill, IntegralHeight = false };
        _lstLogFiles.SelectedIndexChanged += (_, _) => LoadSelectedLog();
        var btnRefresh = Btn("Aktualisieren", async (_, _) => await RefreshLogFilesAsync());
        var left = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        left.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        left.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        left.Controls.Add(_lstLogFiles, 0, 0);
        left.Controls.Add(Flow(btnRefresh), 0, 1);

        _txtLog = new TextBox
        {
            Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both,
            WordWrap = false, Font = MonoFont, BackColor = SystemColors.Window
        };
        _chkAutoScroll = Chk("Automatisch ans Ende scrollen");
        _chkAutoScroll.Checked = true;
        _chkAutoScroll.Dock = DockStyle.Bottom;
        var right = new Panel { Dock = DockStyle.Fill };
        right.Controls.Add(_txtLog);
        right.Controls.Add(_chkAutoScroll);

        var split = _splitLog = new SplitContainer { Dock = DockStyle.Fill, FixedPanel = FixedPanel.Panel1 };
        split.Panel1.Controls.Add(Grp("Logdateien", left, DockStyle.Fill));
        split.Panel2.Controls.Add(Grp("Inhalt (live)", right, DockStyle.Fill));

        _txtLogDir = Txt(380);
        _txtLogDir.PlaceholderText = @"leer = %ProgramData%\OpnSenseACME2Exchange\Logs (Pfad auf dem Dienst-Rechner)";
        _numRetain = new NumericUpDown { Minimum = 1, Maximum = 3650, Width = 70 };
        _chkDebug = Chk("Debug-Ausgaben");
        var settings = Rows(
            ("Log-Verzeichnis:", _txtLogDir),
            ("Aufbewahrung (Tage):", Flow(_numRetain, _chkDebug)));

        _pageLog.Controls.Add(split);
        _pageLog.Controls.Add(Grp("Einstellungen", settings, DockStyle.Bottom));
    }

    private void BuildServicePage()
    {
        _txtServiceHost = Txt(220);
        _txtServiceHost.PlaceholderText = ". = dieser Rechner";
        _btnConnect = Btn("Verbinden", async (_, _) => await ConnectAsync(showErrors: true));
        _lblConn = Lbl("Nicht verbunden.");
        var conn = Rows(
            ("Dienst auf Rechner:", Flow(_txtServiceHost, _btnConnect)),
            ("Status:", _lblConn),
            ("", Lbl("Die GUI kann auch den Dienst auf einem anderen Server bedienen (Named Pipe über SMB/445).")));

        _lblSvcInstalled = Lbl("–");
        _txtSvcAccount = Txt(260);
        _txtSvcAccount.PlaceholderText = @"DOMÄNE\svc-acme  (normales Domänenkonto, kein gMSA)";
        _txtSvcPassword = Txt(200, password: true);
        _txtSvcPassword.PlaceholderText = "Passwort des Dienstkontos";
        _txtSvcAccess = Txt(360);
        _txtSvcAccess.PlaceholderText = @"optional, z.B. DOMÄNE\IT-Admins (kommagetrennt)";

        _btnSvcInstall = Btn("Installieren / Konto ändern", async (_, _) => await AdminAsync(ServiceHost.AdminAction.Install));
        _btnSvcUpdate = Btn("Programm aktualisieren", async (_, _) => await AdminAsync(ServiceHost.AdminAction.Update));
        _btnSvcStart = Btn("Starten", async (_, _) => await AdminAsync(ServiceHost.AdminAction.Start));
        _btnSvcStop = Btn("Stoppen", async (_, _) => await AdminAsync(ServiceHost.AdminAction.Stop));
        _btnSvcUninstall = Btn("Deinstallieren", async (_, _) => await AdminAsync(ServiceHost.AdminAction.Uninstall));
        _btnSvcAccess = Btn("Zugriff setzen", async (_, _) => await AdminAsync(ServiceHost.AdminAction.Access));

        var install = Rows(
            ("Installiert:", _lblSvcInstalled),
            ("Dienstkonto:", _txtSvcAccount),
            ("Passwort:", _txtSvcPassword),
            ("GUI-Zugriff zusätzlich:", _txtSvcAccess),
            ("", Flow(_btnSvcInstall, _btnSvcUpdate, _btnSvcStart, _btnSvcStop, _btnSvcAccess, _btnSvcUninstall)),
            ("", Lbl("Erfordert Administratorrechte (UAC). Das Dienstkonto braucht Exchange-RBAC (Organization bzw. Server Management) " +
                     "und erhält automatisch 'Als Dienst anmelden'. Das Programm wird nach " + Infrastructure.AppPaths.InstallDirectory +
                     " kopiert, Daten liegen in " + Infrastructure.AppPaths.DataDirectory + ".")));

        _txtSvcLog = new TextBox
        {
            Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
            Font = MonoFont, BackColor = SystemColors.Window
        };

        _pageService.Controls.Add(Grp("Protokoll der Dienstverwaltung", _txtSvcLog, DockStyle.Fill));
        _pageService.Controls.Add(Grp("Windows-Dienst auf diesem Rechner", install));
        _pageService.Controls.Add(Grp("Verbindung", conn));
    }
}
