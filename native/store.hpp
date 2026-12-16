#pragma once
#include "core.hpp"
struct Store {
    J cfg;
    Vault vault;
    QSqlDatabase db;
    bool dbOk = false;
    S warning;
    Store() {
        S dir = baseDir(), legacy = QFileInfo(dir).absolutePath() + "/MultiExtract";
        QDir().mkpath(dir);
        bool fresh = !QFile::exists(dir + "/config.json");
        cfg = readJson((fresh ? legacy : dir) + "/config.json");
        if (fresh) {
            cfg["explorer_menu"] = false;
            cfg["ui_layout_mode"] = "workbench";
            if (!QFile::exists(vault.path) && QFile::exists(legacy + "/password_vault.json") &&
                !QFile::copy(legacy + "/password_vault.json", vault.path))
                warning = "无法导入原密码库";
        }
        vault.load();
        if (!vault.valid)
            warning = "无法解密密码库，已禁用写入";
        db = QSqlDatabase::addDatabase("QSQLITE");
        db.setDatabaseName(dir + "/task_history.sqlite3");
        db.setConnectOptions("QSQLITE_BUSY_TIMEOUT=200");
        if (!db.open()) {
            warning = "历史记录不可用";
            return;
        }
        QSqlQuery q(db);
        q.exec("PRAGMA journal_mode=WAL");
        q.exec("PRAGMA synchronous=NORMAL");
        dbOk = q.exec("CREATE TABLE IF NOT EXISTS tasks(archive_key TEXT PRIMARY KEY,source TEXT NOT "
                      "NULL,recorded_at INTEGER NOT NULL,result TEXT)");
        q.exec("CREATE INDEX IF NOT EXISTS tasks_by_time ON tasks(recorded_at)");
        if (fresh && QFile::exists(legacy + "/task_history.sqlite3")) {
            q.prepare("ATTACH DATABASE ? AS legacy");
            q.addBindValue(legacy + "/task_history.sqlite3");
            if (q.exec()) {
                if (!q.exec("INSERT OR IGNORE INTO tasks SELECT archive_key,source,recorded_at,result FROM "
                            "legacy.tasks"))
                    warning = "历史记录导入失败";
                q.exec("DETACH DATABASE legacy");
            } else
                warning = "无法打开旧版历史记录";
        }
    }
    void record(S file, J result = {}, bool remove = false) {
        QSqlQuery q(db);
        q.prepare(remove ? "DELETE FROM tasks WHERE archive_key=?"
                         : "INSERT OR REPLACE INTO tasks VALUES(?,?,?,?)");
        q.addBindValue(pathWin(file).toLower());
        if (!remove) {
            q.addBindValue(file);
            q.addBindValue(QDateTime::currentMSecsSinceEpoch() * 1000000);
            q.addBindValue(result.isEmpty() ? QVariant() : QVariant(S::fromUtf8(json(result))));
        }
        if (!q.exec())
            warning = "历史记录写入失败";
    }
    bool persist() { return save(baseDir() + "/config.json", json(cfg)); }
};
inline bool explorer(bool on) {
    S command = "\"" + pathWin(entryExe()) + "\" --quick-extract \"%1\"";
    for (auto ext : Paths{"zip", "rar", "7z", "enc", "pea", "mp4"}) {
        QSettings reg("HKEY_CURRENT_USER\\Software\\Classes\\SystemFileAssociations\\." + ext +
                          "\\shell\\MultiExtract.NativePreview",
                      QSettings::NativeFormat);
        if (on) {
            reg.setValue(".", "用破壳解压快速解压（4.0）");
            reg.setValue("Icon", pathWin(entryExe()) + ",0");
            reg.setValue("MultiSelectModel", "Single");
            reg.setValue("command/.", command);
        } else
            reg.remove("");
        reg.sync();
        if (reg.status() != QSettings::NoError)
            return false;
    }
    return true;
}
inline S themeSheet(S accent, bool dark, int size) {
    return S(R"(
 QWidget{color:%1;font-size:%8pt;}
 QMainWindow,QDialog,QWidget#right,QScrollArea{background:%2;}
 QWidget#card,QFrame#side,QMenu,QComboBox QAbstractItemView,QPlainTextEdit{background:%3;}
 QWidget#card{border:1px solid %4;border-radius:14px;}
 QFrame#side{border-right:1px solid %4;}
 QLabel{background:transparent;border:0;}
 QLabel#headline{font-size:19pt;font-weight:700;}
 QLabel#title{font-size:12pt;font-weight:600;}
 QLabel#brand{font-size:15pt;font-weight:700;}
 QLabel#muted,QLabel#small{color:%5;font-size:9pt;}
 QLabel#badge{color:%6;font-weight:600;font-size:9pt;}
 QPushButton,QComboBox,QLineEdit,QSpinBox,QPlainTextEdit{padding:7px 11px;border-radius:7px;border:1px solid %4;background:%3;min-height:18px;}
 QPushButton:focus,QLineEdit:focus,QComboBox:focus,QPlainTextEdit:focus{border:1px solid %6;}
 QPushButton:hover,QComboBox:hover{border-color:%6;color:%6;}
 QPushButton:pressed{background:%7;}
 QPushButton#action,QPushButton:checked{color:white;background:%6;border-color:%6;font-weight:600;}
 QPushButton#action:hover{background:%9;}
 QPushButton:disabled,QPushButton#action:disabled{background:%2;color:%5;border-color:%4;}
 QPushButton#nav{text-align:left;border:0;background:transparent;padding:9px 10px;}
 QPushButton#nav:hover{color:%6;background:%7;}
 QPushButton#link{border:0;background:transparent;color:%6;font-weight:600;}
 QComboBox::drop-down{border:none;width:26px;}
 QCheckBox{spacing:7px;padding:3px;}
 QListWidget{background:transparent;border:0;outline:none;}
 QListWidget::item{padding:10px 7px;margin:2px;border-radius:7px;}
 QListWidget::item:hover{background:%2;}
 QListWidget::item:selected{color:%6;background:%7;font-weight:600;}
 QProgressBar{background:%4;max-height:7px;border-radius:3px;border:0;}
 QProgressBar::chunk{background:%6;border-radius:3px;}
 QScrollArea{border:0;}
 QScrollBar:vertical{background:transparent;width:7px;}
 QScrollBar::handle:vertical{background:%4;border-radius:3px;min-height:24px;}
 QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical{height:0;}
 QToolTip{background:%3;color:%1;border:1px solid %4;padding:6px;}
 QMenu::item{padding:7px 20px;}
 QMenu::item:selected{background:%7;}
 )")
        .arg(dark ? "#e8edf6" : "#172841", dark ? "#141923" : "#f3f6fb", dark ? "#202735" : "#ffffff",
             dark ? "#384253" : "#dfe6f0", dark ? "#becae0" : "#61728a", accent, dark ? "#293950" : "#e8efff",
             S::number(size), QColor(accent).darker(112).name());
}
