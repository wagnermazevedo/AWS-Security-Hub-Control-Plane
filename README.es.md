# AWS Security Hub as Control Plane

**Youtube Link:** https://www.youtube.com/watch?v=4f2zslXf4DE

<p align="center">
  <b>Español</b> •
  <a href="README.md">Português / English</a>
</p>

<p align="center">
  <img src="docs/topologia.svg" alt="Topología del Security Hub as Control Plane" width="900">
</p>

---

## 🌎 Español

¿Conoces ese panel de Security Hub lleno de findings que todos miran, alguien exporta a una hoja de cálculo y tres meses después todo sigue igual? Este repositorio existe para cambiar eso.

La idea es simple: en lugar de solo **mirar** Security Hub, pasamos a **actuar** desde él. El código lee los findings, verifica si el problema todavía existe de verdad, decide qué hacer con cada uno y, cuando tiene sentido, corrige el recurso y cierra el finding con una nota que explica lo que se hizo.

> Este repositorio es parte de la serie **AWS Security Control Plane** y nace del template [AWS Security Control Plane Scripts](https://github.com/wagnermazevedo/AWS-Security-Control-Plane-Scripts): mismo contrato, mismas salidas, mismo `test-control-plane.sh`.
>
> Esta guía en español cubre las **instrucciones de uso**. Permisos, cómo agregar un control nuevo y la estructura completa están en el [README principal](README.md) (portugués e inglés).
>
> ⚠️ **Ejecútalo en una cuenta de pruebas.** El laboratorio desactiva algunas protecciones de la cuenta a propósito, para tener algo que corregir.

### Antes que nada: clona (o actualiza) la serie en AWS CloudShell

AWS CloudShell es una terminal en el navegador que ya viene autenticada, con la AWS CLI y Git instalados. Es la forma más rápida de probar toda la serie.

```bash
cd ~
for repo in $(gh repo list wagnermazevedo -L 100 --json name -q '.[].name' | grep -E '^AWS-.*Control-Plane'); do
    if [ -d "$repo/.git" ]; then
        git -C "$repo" pull --ff-only          # ya clonado: solo actualiza
    else
        gh repo clone "wagnermazevedo/$repo"   # primera vez: clona
    fi
done
```

El mismo comando sirve para la primera vez y para actualizar después. El `--ff-only` nunca mezcla cambios: si modificaste algún archivo localmente, Git te avisa y no toca ese repositorio. (Si la GitHub CLI no está autenticada, ejecuta `gh auth login` antes.)

### Qué vas a aprender aquí

- Usar Security Hub como **fuente de la verdad**, incluso de compliance (FSBP, CIS, NIST, PCI DSS).
- Decidir el destino de cada control **antes** de que aparezca el finding, en un archivo YAML legible.
- **Cerrar el ciclo:** corregir, verificar y solo entonces marcar el finding como resuelto.
- Guardar la evidencia de cada ejecución, para cuando alguien pregunte "¿quién cambió esto y cuándo?".

### Los controles de este episodio

| Control | Qué verifica | Qué hace el código |
|---|---|---|
| **S3.1** | Block Public Access activado en la cuenta | Corrige solo (AUTO) |
| **S3.8** | Block Public Access activado en el bucket | Corrige solo (AUTO) |
| **EC2.2** | Security group `default` sin reglas | Corrige solo (AUTO), y solo toca SG llamados `default` |
| **EC2.7** | Cifrado de EBS activado por defecto | Corrige solo (AUTO) |
| **IAM.4** | Usuario root sin access key | Avisa y apunta al runbook (MANUAL) |

El IAM.4 queda manual a propósito: no todo debe corregirse con un script, y la clave de root es el mejor ejemplo.

### Cómo funciona: scan, plan y remediate

1. **Scan, que solo mira.** Busca los findings fallidos de los controles del mapa y, para cada uno, consulta el recurso real. Algunos controles se reevalúan cada cierto tiempo, y el finding puede estar atrasado respecto a la realidad.
2. **Plan, que solo decide.** Cruza cada finding con el mapa de controles (`config/remediate_map.yaml` y los archivos de `config/controls/`) y escribe un plan: corregir (`AUTO`), avisar (`MANUAL`), aceptar como excepción (`SUPPRESS`) o no hacer nada porque ya está todo bien (`NO_ACTION`).
3. **Remediate, que actúa con cuidado.** Por defecto se ejecuta en dry-run. En modo apply busca el finding otra vez, corrige, verifica y solo entonces lo marca como `RESOLVED`. Los ítems manuales quedan `NOTIFIED` y las excepciones `SUPPRESSED`, siempre con una nota.

> **La regla de oro:** nada se corrige por accidente. En dry-run no se llama ninguna API de escritura, ni en el recurso ni en Security Hub.

**¿Y las excepciones?** A veces un bucket realmente tiene que ser público. En ese caso, ponle la etiqueta `scp-exception` con el motivo y la etiqueta `exception-owner` con el responsable. El finding pasa a `SUPPRESSED`, con la justificación registrada. Sin responsable no vale: vuelve a `MANUAL`.

### Manos a la obra en AWS CloudShell

**1. Clona e instala**

```bash
cd ~
git clone https://github.com/wagnermazevedo/AWS-Security-Hub-Control-Plane.git
pip3 install --user -r ~/AWS-Security-Hub-Control-Plane/requirements.txt
```

**2. Monta el laboratorio**

```bash
python3 ~/AWS-Security-Hub-Control-Plane/scripts/99_securityhub_lab_setup.py --region us-east-1
```

El script 99 prepara todo: activa AWS Config, Security Hub y el estándar FSBP, guarda cómo estaba la cuenta, desactiva el Block Public Access de la cuenta y el cifrado de EBS por defecto, y crea un stack de CloudFormation con un bucket público y un security group abierto.

Un consejo: S3.8 y EC2.2 aparecen en minutos, pero S3.1 y EC2.7 se evalúan periódicamente y pueden tardar algunas horas. Conviene ejecutar el setup con anticipación.

**3. Ejecuta el ciclo** (todo desde `$HOME`)

```bash
cd ~
python3 ~/AWS-Security-Hub-Control-Plane/scripts/00_securityhub_scan.py --region us-east-1
python3 ~/AWS-Security-Hub-Control-Plane/scripts/01_securityhub_plan.py
python3 ~/AWS-Security-Hub-Control-Plane/scripts/02_securityhub_remediate.py --region us-east-1 --mode dry-run
python3 ~/AWS-Security-Hub-Control-Plane/scripts/02_securityhub_remediate.py --region us-east-1 --mode apply
```

No necesitas pasar ninguna ruta. El scan guarda en `outputs/<timestamp>/`, el plan toma solo el scan más reciente y guarda `outputs/remediation_plan.yaml`, y el remediate lee ese plan. Si quieres usar un scan específico, pasa `--input-yaml` al plan (y `--yaml` al remediate).

Si prefieres, el orquestador del template hace todo de una vez (desde `$HOME`):

```bash
~/AWS-Security-Hub-Control-Plane/test-control-plane.sh AWS-Security-Hub-Control-Plane dry-run
```

**4. Deja la casa en orden**

```bash
python3 ~/AWS-Security-Hub-Control-Plane/scripts/99_securityhub_lab_setup.py --region us-east-1 --destroy
```

Elimina el laboratorio y devuelve la cuenta exactamente como estaba antes del setup. Security Hub y Config siguen activados.

### Qué se guarda en cada ejecución

Cada ejecución crea una carpeta nueva en `outputs/<timestamp>/`, y nada se sobrescribe:

- **YAML** (`securityhub_findings_export.yaml`): la entrada del plan.
- **JSON:** la fuente de la verdad, con el finding original completo.
- **CSV:** listo para consultar en Amazon Athena.
- **Markdown** (`summary.md`): un resumen para leer rápido.

### Pruebas

```bash
python3 -m unittest discover -s ~/AWS-Security-Hub-Control-Plane/tests -v
```

Las pruebas ejecutan el ciclo completo en una cuenta simulada, sin necesitar AWS, y validan cada llamada contra el modelo oficial de la API de botocore.

### Desafío de la semana

¡Adopta un control! Sigue el paso a paso del [README principal](README.md) con **GuardDuty.1** (GuardDuty habilitado), u otro que elijas, y envía un pull request. Los mejores aparecen en el próximo episodio.
