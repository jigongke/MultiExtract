#include "pipeline.hpp"
int main(int argc, char **argv) {
    QApplication app(argc, argv);
    auto args = app.arguments();
    if (args.size() < 4 || args.size() > 5)
        return 2;
    QFile report(args[3] + "/result.txt");
    if (!report.open(QIODevice::WriteOnly | QIODevice::NewOnly))
        return 3;
    Task t;
    auto &p = t.plan;
    p.source = args[1];
    p.root = args[3];
    p.target = args.value(4, p.root + "/final");
    p.pref = args[2];
    p.tools = discover();
    p.passwords = qEnvironmentVariable("ME_TEST").split('|');
    p.history = p.passwords;
    p.formats = Paths(p.passwords.size(), S());
    p.verify = true;
    t.work();
    report.write(t.log.toUtf8());
    return t.failed || !t.done ? 1 : 0;
}
