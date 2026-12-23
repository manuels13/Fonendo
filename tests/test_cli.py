from typer.testing import CliRunner

from icsagent.cli import app

runner = CliRunner()


def test_la_ayuda_muestra_los_cuatro_comandos():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("analyze", "chat", "report", "checklist"):
        assert command in result.output


def test_un_comando_sin_implementar_falla_y_lo_dice():
    result = runner.invoke(app, ["analyze"])
    assert result.exit_code == 1
    assert "no está implementado" in result.output
