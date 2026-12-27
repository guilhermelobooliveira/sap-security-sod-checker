# Verificador demonstrativo de conflitos SoD

Projeto independente de portfólio para demonstrar uma checagem simples de **Segregação de Funções (SoD)**. O programa é escrito em Python, usa somente a biblioteca padrão, lê arquivos CSV locais e não se conecta à SAP, à rede ou a qualquer serviço externo.

> **Escopo:** exemplo educacional com identificadores, papéis, permissões e regras inteiramente sintéticos. Não representa experiência profissional, integração com ambiente SAP nem catálogo oficial SAP. Nenhum nome de transação ou regra standard SAP é presumido.

## O que faz

1. Lê as atribuições `usuário → papel`.
2. Expande os papéis atribuídos em permissões conforme um mapeamento fornecido.
3. Compara as permissões efetivas de cada usuário com pares conflitantes definidos em outro CSV.
4. Emite relatório Markdown legível ou JSON, identificando usuário, regra, severidade, permissões e papéis que concederam cada permissão.
5. Interrompe a análise com erro claro se os arquivos estiverem incompletos ou inconsistentes (por exemplo, papel atribuído sem mapeamento ou regra apontando para permissão inexistente).

A checagem é por usuário, não por grupo: os dois lados de uma regra precisam estar presentes para o mesmo `user_id`. Linhas repetidas de atribuição ou de permissão são tratadas como conjuntos e não duplicam resultados.

## Requisitos e execução

- Python 3.10 ou superior (tipagem moderna usada no código).
- Nenhuma dependência externa ou instalação de pacote.
- Execução offline, a partir desta pasta:

```bash
python3 sod_checker.py
```

Por padrão, usa os CSVs em `data/` e imprime Markdown no terminal. Exemplo com saída JSON gravada em arquivo:

```bash
python3 sod_checker.py --format json --output relatorio.json
```

Também é possível escolher cada entrada:

```bash
python3 sod_checker.py \
  --assignments data/assignments.csv \
  --role-permissions data/role_permissions.csv \
  --rules data/rules.csv \
  --format markdown --output relatorio.md
```

Códigos de saída: `0` para análise concluída, inclusive quando há apontamentos; `2` para erro de entrada ou gravação. Erros são escritos em `stderr`.

## Formatos de entrada

Os cabeçalhos são obrigatórios. CSVs UTF-8 (com ou sem BOM) são aceitos; espaços externos nos campos são removidos.

### `assignments.csv`

| Coluna | Significado |
|---|---|
| `user_id` | Identificador sintético da pessoa/conta analisada. |
| `role_id` | Identificador sintético do papel atribuído. |

Uma linha para cada atribuição usuário-papel. O identificador de usuário deve ser consistente entre as linhas.

### `role_permissions.csv`

| Coluna | Significado |
|---|---|
| `role_id` | Papel sintético. |
| `permission_id` | Permissão abstrata concedida pelo papel. |

Um papel pode aparecer em várias linhas para mapear várias permissões. Cada papel atribuído precisa ter ao menos um mapeamento.

### `rules.csv`

| Coluna | Significado |
|---|---|
| `rule_id` | Identificador único da regra. |
| `permission_a` | Primeiro identificador de permissão do par conflitante. |
| `permission_b` | Segundo identificador de permissão do par conflitante. |
| `severity` | Rótulo informativo definido por quem configura as regras (ex.: `high`). |
| `description` | Explicação humana do conflito hipotético. |

Cada permissão citada numa regra deve existir em pelo menos um mapeamento papel-permissão. O programa não atribui severidade por conta própria; ela é apenas reproduzida no relatório.

## Exemplo incluído

Os arquivos em `data/` usam nomes como `ROLE-REQUEST`, `DEMO-DOC-CREATE` e `DEMO-PAYMENT-RELEASE`, inventados para esta demonstração. `USR-001` tem dois papéis que, segundo a regra de exemplo, combinam criação de documento com liberação de pagamento e edição de fornecedor com liberação de pagamento. `USR-002` e `USR-003` não devem gerar apontamentos. Os rótulos não correspondem a objetos SAP reais.

O relatório padrão mostra resumo, combinações encontradas, permissões, papéis de origem e limitações. A ausência de apontamento significa apenas que nenhum par configurado apareceu nos dados fornecidos.

## Testes

Executar a suíte com `unittest`, também sem dependências externas:

```bash
python3 -m unittest discover -s tests -v
```

Os testes cobrem detecção de conflito entre papéis, ausência de conflito, deduplicação, papel atribuído sem mapeamento e regra com permissão sem mapeamento.

## Limitações e uso responsável

- É um verificador de pares explícitos simples; não implementa análise de risco corporativa ou certificação de acessos.
- Não consulta usuários, autorizações, papéis, transações, logs nem configurações de nenhum sistema real; não importa exportações SAP nem conhece semântica SAP.
- A completude e a correção dos CSVs e das regras são responsabilidade de quem os prepara. O programa só consegue avaliar os dados informados.
- Não modela herança complexa, condições organizacionais, acesso indireto, permissões em tempo de execução, exceções, controles compensatórios, aprovações ou risco residual.
- Uma combinação reportada é um **item para revisão**, não prova de abuso, violação de política ou acesso efetivo. Um resultado sem apontamentos também não comprova que o acesso é seguro.
- Não use esta demonstração para conceder/remover acesso, aprovar auditoria ou tomar decisão de produção. Em uso real, regras devem ser aprovadas por responsáveis de segurança e negócio, e resultados validados em contexto.

## Estrutura

```text
sod_checker.py             implementação CLI
data/                      exemplos sintéticos em CSV
tests/test_sod_checker.py  testes unitários padrão
README.md                  documentação
```
