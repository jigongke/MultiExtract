#include "window.hpp"

#ifdef ACCEPTANCE
#include "accept.hpp"
#endif
int main(int argc, char **argv) {
    QApplication app(argc, argv);
    app.setStyle("Fusion");
    app.setApplicationName("MultiExtract Native");
    auto args = app.arguments().mid(1);
#ifdef ACCEPTANCE
    return acceptance(app, args);
#else
    bool quick = args.removeAll("--quick-extract") > 0;
    Paths files;
    for (S f : args)
        if (!f.startsWith("-"))
            files << QFileInfo(f).absoluteFilePath();
    S name = "MultiExtract4-" +
             S::fromLatin1(
                 QCryptographicHash::hash(baseDir().toUtf8(), QCryptographicHash::Sha256).toHex().left(24));
    QLocalServer server;
    server.setSocketOptions(QLocalServer::UserAccessOption);
    QDir().mkpath(baseDir());
    QLockFile lock(baseDir() + "/preview.lock");
    if (!lock.tryLock(0)) {
        for (int i = 0; i < 25; i++) {
            QLocalSocket socket;
            socket.connectToServer(name);
            if (socket.waitForConnected(200)) {
                socket.write(json({{"files", A::fromStringList(files)}, {"quick", quick}}) + "\n");
                socket.flush();
                socket.waitForBytesWritten(1500);
                socket.disconnectFromServer();
                return 0;
            }
            QThread::msleep(80);
        }
        QMessageBox::warning(nullptr, "破壳解压", "现有实例暂未响应，请稍后重试。");
        return 1;
    }
    if (!server.listen(name))
        return 2;
    Window w;
    QObject::connect(&server, &QLocalServer::newConnection, &w, [&] {
        while (auto socket = server.nextPendingConnection()) {
            auto receive = [&w, socket] {
                if (socket->bytesAvailable() > 4 * 1024 * 1024) {
                    socket->abort();
                    return;
                }
                if (!socket->canReadLine())
                    return;
                auto data = QJsonDocument::fromJson(socket->readLine()).object();
                Paths files;
                for (auto p : data["files"].toArray())
                    if (QDir::isAbsolutePath(p.toString()))
                        files << p.toString();
                w.add(files, data["quick"].toBool());
                w.showNormal();
                w.raise();
                w.activateWindow();
            };
            QObject::connect(socket, &QLocalSocket::readyRead, &w, receive);
            QObject::connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
            receive();
        }
    });
    w.show();
    w.add(files, quick);
    return app.exec();
#endif
}
