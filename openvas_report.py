#!/usr/bin/env python3

print(r"""
   ____                                      ____                        __     ______         
  / __ \____  ___  ____ _   ______ ______   / __ \___  ____  ____  _____/ /_   / ____/__  ____ 
 / / / / __ \/ _ \/ __ \ | / / __ `/ ___/  / /_/ / _ \/ __ \/ __ \/ ___/ __/  / / __/ _ \/ __ \
/ /_/ / /_/ /  __/ / / / |/ / /_/ (__  )  / _, _/  __/ /_/ / /_/ / /  / /_   / /_/ /  __/ / / /
\____/ .___/\___/_/ /_/|___/\__,_/____/  /_/ |_|\___/ .___/\____/_/   \__/   \____/\___/_/ /_/ 
    /_/                                            /_/                                         
                                                                                  Version 1.0
---------------------------------------------------------------------------------------------
              OpenVAS Report Generator
---------------------------------------------------------------------------------------------
   ✔ Conversão automática de relatório XML
   ✔ Extração de CVE, CVSS, descrição e solução
   ✔ Planilha formatada profissionalmente
   ✔ Dashboard com gráfico de severidade
---------------------------------------------------------------------------------------------
   Autor: Carlos Tuma - Bl4dsc4n
---------------------------------------------------------------------------------------------
""")

import xml.etree.ElementTree as ET
import sys
import re
from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.styles import Font
from openpyxl.chart.label import DataLabelList
from openpyxl.chart.series import DataPoint


if len(sys.argv) < 3:
    print("Uso: python3 openvas_report.py report.xml saida.xlsx")
    sys.exit(1)

input_xml = sys.argv[1]
output_file = sys.argv[2]

if not output_file.lower().endswith(".xlsx"):
    print("[!] O arquivo de saída deve obrigatoriamente ser .xlsx")
    sys.exit(1)


tree = ET.parse(input_xml)
root = tree.getroot()

wb = Workbook()
ws = wb.active
ws.title = "Vulnerabilidades"

headers = [
    "Host",
    "Porta",
    "Nome",
    "Severidade",
    "CVSS",
    "CVE",
    "Descrição",
    "Solução"
]

ws.append(headers)

for col in ws[1]:
    col.font = Font(bold=True)

severity_count = {
    "Critical": 0,
    "High": 0,
    "Medium": 0,
    "Low": 0,
    "Log": 0
}

def extrair_ip(texto):
    if not texto:
        return ""
    match = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", texto)
    return match.group(0) if match else texto.strip()


for result in root.findall(".//result"):

    threat = result.findtext("threat", "").strip()

    if threat in ["Log", "Debug", ""]:
        continue

    severity = result.findtext("severity", "0").strip()
    port = result.findtext("port", "").strip()

    host_name = result.findtext("name", "")
    host_tag = result.findtext("host", "")

    host = ""

    if host_name and extrair_ip(host_name):
        host = extrair_ip(host_name)
    elif host_tag and extrair_ip(host_tag):
        host = extrair_ip(host_tag)

    if host == "127.0.0.1":
        host = extrair_ip(host_name) or extrair_ip(host_tag)

    nvt = result.find("nvt")
    if nvt is None:
        continue

    nome = nvt.findtext("name", "").strip()
    cvss = nvt.findtext("cvss_base", severity).strip()

    tags = nvt.findtext("tags", "")
    descricao = ""
    solucao = ""

    if tags:
        match_desc = re.search(r"summary=(.*?)(\||$)", tags)
        if match_desc:
            descricao = match_desc.group(1).strip()

        match_sol = re.search(r"solution=(.*?)(\||$)", tags)
        if match_sol:
            solucao = match_sol.group(1).strip()

    if not descricao:
        descricao = result.findtext("description", "").strip()

    if not solucao:
        solucao = nvt.findtext("solution", "").strip()

    cves = []
    for ref in nvt.findall(".//ref"):
        if ref.get("type") == "cve":
            cves.append(ref.get("id"))

    cve_string = ", ".join(cves)

    ws.append([
        host,
        port,
        nome,
        threat,
        cvss,
        cve_string,
        descricao,
        solucao
    ])

    if threat in severity_count:
        severity_count[threat] += 1


for col in ws.columns:
    ws.column_dimensions[col[0].column_letter].width = 25


ws2 = wb.create_sheet("Resumo")
ws2.append(["Severidade", "Quantidade"])

ordered_severity = ["Critical", "High", "Medium", "Low", "Log"]

for sev in ordered_severity:
    ws2.append([sev, severity_count[sev]])

for col in ws2[1]:
    col.font = Font(bold=True)

chart = BarChart()
chart.type = "col"
chart.style = 13
chart.title = "Distribuição de Vulnerabilidades"
chart.y_axis.title = "Quantidade"
chart.x_axis.title = "Severidade"
chart.width = 22
chart.height = 12

data = Reference(ws2, min_col=2, min_row=1, max_row=6)
cats = Reference(ws2, min_col=1, min_row=2, max_row=6)

chart.add_data(data, titles_from_data=True)
chart.set_categories(cats)

chart.dataLabels = DataLabelList()
chart.dataLabels.showVal = True

colors = ["8B0000", "FF0000", "FFA500", "FFFF00", "808080"]

for i, color in enumerate(colors):
    point = DataPoint(idx=i)
    point.graphicalProperties.solidFill = color
    chart.series[0].dPt.append(point)

ws2.add_chart(chart, "E2")


wb.save(output_file)

print(f"\n[+] Relatório profissional gerado com sucesso: {output_file}")
