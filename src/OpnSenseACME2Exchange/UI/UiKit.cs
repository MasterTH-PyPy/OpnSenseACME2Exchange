namespace OpnSenseACME2Exchange.UI;

/// <summary>Kleine Fabrik für einheitliche Standard-Controls (graues Windows-Design der Tool-Suite).</summary>
internal static class UiKit
{
    public static readonly Font MonoFont = new("Consolas", 9F);
    public static readonly Font BoldFont = new("Segoe UI", 9F, FontStyle.Bold);

    public static Label Lbl(string text, bool bold = false) => new()
    {
        Text = text,
        AutoSize = true,
        Anchor = AnchorStyles.Left,
        Margin = new Padding(3, 6, 3, 3),
        MaximumSize = new Size(900, 0), // lange Hinweise umbrechen statt abschneiden
        Font = bold ? BoldFont : null!
    };

    public static TextBox Txt(int width = 260, bool password = false) => new()
    {
        Width = width,
        UseSystemPasswordChar = password,
        Anchor = AnchorStyles.Left,
        Margin = new Padding(3)
    };

    public static Button Btn(string text, EventHandler? click = null, int width = 0)
    {
        var b = new Button
        {
            Text = text,
            AutoSize = width == 0,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(8, 2, 8, 2),
            Margin = new Padding(3),
            UseVisualStyleBackColor = true
        };
        if (width > 0) { b.Width = width; b.Height = 28; }
        if (click != null) b.Click += click;
        return b;
    }

    public static CheckBox Chk(string text) => new()
    {
        Text = text,
        AutoSize = true,
        Margin = new Padding(3, 5, 3, 3)
    };

    public static GroupBox Grp(string text, Control content, DockStyle dock = DockStyle.Top)
    {
        bool auto = dock is DockStyle.Top or DockStyle.Bottom;
        var g = new GroupBox
        {
            Text = text,
            Dock = dock,
            Padding = new Padding(8),
            AutoSize = auto,
            AutoSizeMode = AutoSizeMode.GrowAndShrink
        };
        // Bei automatisch wachsenden Gruppen bestimmt der Inhalt die Höhe
        content.Dock = auto ? DockStyle.Top : DockStyle.Fill;
        g.Controls.Add(content);
        return g;
    }

    /// <summary>Zweispaltiges Formular (Label | Control).</summary>
    public static TableLayoutPanel Rows(params (string Label, Control Control)[] rows)
    {
        var t = new TableLayoutPanel
        {
            ColumnCount = 2,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(0)
        };
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        foreach (var (label, control) in rows)
        {
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            if (label.Length > 0) t.Controls.Add(Lbl(label));
            else t.Controls.Add(new Label { AutoSize = true });
            t.Controls.Add(control);
        }
        return t;
    }

    public static FlowLayoutPanel Flow(params Control[] controls)
    {
        var f = new FlowLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,
            Margin = new Padding(0),
            Padding = new Padding(0)
        };
        f.Controls.AddRange(controls);
        return f;
    }

    public static DataGridView Grid()
    {
        var g = new DataGridView
        {
            Dock = DockStyle.Fill,
            AllowUserToResizeRows = false,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            MultiSelect = true,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = SystemColors.Window,
            BorderStyle = BorderStyle.FixedSingle,
            EditMode = DataGridViewEditMode.EditOnKeystrokeOrF2
        };
        g.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize;
        g.ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText; // Strg+C kopiert die markierten Zellen
        g.ShowCellToolTips = true;
        g.CellToolTipTextNeeded += (_, e) =>
        {
            if (e.RowIndex < 0 || e.ColumnIndex < 0) return;
            var text = g.Rows[e.RowIndex].Cells[e.ColumnIndex].Value?.ToString();
            if (!string.IsNullOrEmpty(text) && text.Length > 40) e.ToolTipText = WrapForTooltip(text);
        };
        return g;
    }

    /// <summary>Lange Meldungen für Tooltips an Trennstellen umbrechen.</summary>
    public static string WrapForTooltip(string text, int width = 110)
    {
        var parts = text.Replace(" | ", "\n").Replace("; ", ";\n").Split('\n');
        var sb = new System.Text.StringBuilder();
        foreach (var part in parts)
        {
            var line = part;
            while (line.Length > width)
            {
                var cut = line.LastIndexOf(' ', width);
                if (cut < width / 2) cut = width;
                sb.AppendLine(line[..cut].TrimEnd());
                line = line[cut..].TrimStart();
            }
            sb.AppendLine(line);
        }
        return sb.ToString().TrimEnd();
    }

    /// <summary>Doppelklick auf eine schreibgeschützte Zelle zeigt den vollen Text (markier- und kopierbar).</summary>
    public static void ShowFullTextOnDoubleClick(DataGridView g, Form owner)
    {
        g.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex < 0 || e.ColumnIndex < 0) return;
            var cell = g.Rows[e.RowIndex].Cells[e.ColumnIndex];
            if (!cell.ReadOnly && !g.Columns[e.ColumnIndex].ReadOnly) return;
            var text = cell.Value?.ToString();
            if (string.IsNullOrEmpty(text) || text.Length <= 40) return;
            ShowText(owner, $"{g.Columns[e.ColumnIndex].HeaderText} – {g.Rows[e.RowIndex].Cells[1].Value}", text);
        };
    }

    public static void ShowText(Form owner, string title, string text)
    {
        using var f = new Form
        {
            Text = title, Icon = owner.Icon, StartPosition = FormStartPosition.CenterParent,
            Size = new Size(900, 420), MinimizeBox = false, ShowInTaskbar = false, Font = owner.Font
        };
        var box = new TextBox
        {
            Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = true,
            Font = MonoFont, BackColor = SystemColors.Window, Text = WrapForTooltip(text, 140).Replace("\r\n", "\n").Replace("\n", Environment.NewLine)
        };
        var copy = Btn("In Zwischenablage kopieren", (_, _) => Clipboard.SetText(text));
        var close = Btn("Schließen", (_, _) => f.Close());
        var bar = Flow(copy, close);
        bar.Dock = DockStyle.Bottom;
        bar.Padding = new Padding(6);
        f.Controls.Add(box);
        f.Controls.Add(bar);
        f.ShowDialog(owner);
    }

    public static DataGridViewTextBoxColumn Col(string name, string header, float weight, bool readOnly = false) => new()
    {
        Name = name,
        HeaderText = header,
        FillWeight = weight,
        ReadOnly = readOnly,
        SortMode = DataGridViewColumnSortMode.NotSortable
    };

    public static Icon AppIcon()
    {
        var asm = typeof(UiKit).Assembly;
        using var s = asm.GetManifestResourceStream("OpnSenseACME2Exchange.app.ico");
        return s != null ? new Icon(s) : SystemIcons.Application;
    }

    public static Color OutcomeColor(Core.Engine.ServerOutcome o) => o switch
    {
        Core.Engine.ServerOutcome.Ok => Color.FromArgb(220, 245, 220),
        Core.Engine.ServerOutcome.Skipped => SystemColors.Window,
        Core.Engine.ServerOutcome.DryRun => Color.FromArgb(225, 235, 250),
        Core.Engine.ServerOutcome.Warning => Color.FromArgb(255, 243, 205),
        _ => Color.FromArgb(250, 215, 215)
    };
}
