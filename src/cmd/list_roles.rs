#[derive(clap::Args)]
pub struct ListRolesArgs {
    /// List only roles from specified credential server (ID or URL)
    #[arg(long)]
    server: Option<String>,

    #[arg(long, short = 'o', default_value = "text")]
    output: ListRolesFormat,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum ListRolesFormat {
    Text,
    Oneline,
    Json,
}
impl std::str::FromStr for ListRolesFormat {
    type Err = crate::Error;
    fn from_str(s: &str) -> Result<ListRolesFormat, crate::Error> {
        match s {
            "text" => Ok(ListRolesFormat::Text),
            "oneline" => Ok(ListRolesFormat::Oneline),
            "json" => Ok(ListRolesFormat::Json),
            _ => Err(crate::Error::UserError("unknown --output".to_owned())),
        }
    }
}

#[tokio::main]
pub async fn run(args: &ListRolesArgs) -> Result<(), anyhow::Error> {
    use tokio::io::AsyncWriteExt;

    let mut agent = crate::cmd::agent::connect_or_start().await?;
    let list = agent
        .list_roles(tonic::Request::new(crate::proto::ListRolesRequest {
            server_id: args.server.clone().unwrap_or_default(),
        }))
        .await?
        .into_inner();

    let mut stdout = tokio::io::stdout();

    match args.output {
        ListRolesFormat::Text => {
            let mut role_id_width = 0;
            for server in list.servers.iter() {
                for role in server.roles.iter() {
                    role_id_width = role_id_width.max(role.name.len());
                }
            }

            for server in list.servers.iter() {
                stdout
                    .write_all(format!("{id}\n", id = server.server_id).as_bytes())
                    .await
                    .unwrap();

                if server.logged_in {
                    for role in server.roles.iter() {
                        stdout
                            .write_all(
                                format!(
                                    "    {role:<role_id_width$}  {description}\n",
                                    role = role.name,
                                    description = role.description,
                                )
                                .as_bytes(),
                            )
                            .await
                            .unwrap();
                    }
                } else {
                    stdout
                        .write_all("    not logged in\n".to_string().as_bytes())
                        .await
                        .unwrap();
                }
                stdout.write_all("\n".to_string().as_bytes()).await.unwrap();
            }
        }
        ListRolesFormat::Oneline => {
            let mut server_id_width = 0;
            let mut role_id_width = 0;
            for server in list.servers.iter() {
                server_id_width = server_id_width.max(server.server_id.len());
                for role in server.roles.iter() {
                    role_id_width = role_id_width.max(role.name.len());
                }
            }

            for server in list.servers.iter() {
                for role in server.roles.iter() {
                    stdout
                        .write_all(
                            format!(
                                "{id:<server_id_width$}  {role:<role_id_width$}  {description}\n",
                                id = server.server_id,
                                role = role.name,
                                description = role.description,
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                }
            }
        }
        ListRolesFormat::Json => {
            let json = serde_json::to_string_pretty(&list)?;
            stdout.write_all(json.as_bytes()).await.unwrap();
            stdout.write_all(b"\n").await.unwrap();
        }
    }
    stdout.flush().await.unwrap();

    Ok(())
}

/// The roles of `server_id`, as the agent lists them.
pub async fn roles_of(
    agent: &mut crate::agent::AgentConn,
    server_id: &str,
) -> tonic::Result<Vec<crate::proto::list_roles_response::item::Role>> {
    let list = agent
        .list_roles(tonic::Request::new(crate::proto::ListRolesRequest {
            server_id: server_id.to_owned(),
        }))
        .await?
        .into_inner();
    Ok(list
        .servers
        .into_iter()
        .filter(|s| s.server_id == server_id)
        .flat_map(|s| s.roles)
        .collect())
}

/// Whether `role` may name its account by name, as in `prd/Admin`, rather than by account id.
pub fn may_name_account(role: &str) -> bool {
    role.split_once('/')
        .is_some_and(|(account, _)| !is_account_id(account))
}

fn is_account_id(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit())
}

/// `<account name>/<role>` as the role's own name, `<account id>/<role>`. A role whose first segment names no
/// account is returned as given.
pub fn resolve_account_name(
    roles: &[crate::proto::list_roles_response::item::Role],
    role: &str,
) -> Result<String, String> {
    let Some((account, name)) = role.split_once('/') else {
        return Ok(role.to_owned());
    };
    let in_account: Vec<&str> = roles
        .iter()
        .filter(|r| !account.is_empty() && r.account_name == account)
        .map(|r| r.name.as_str())
        .collect();
    if in_account.is_empty() {
        return Ok(role.to_owned());
    }
    let found: Vec<&str> = in_account
        .iter()
        .copied()
        .filter(|r| r.split_once('/').is_some_and(|(_, n)| n == name))
        .collect();
    match found.as_slice() {
        [one] => Ok((*one).to_owned()),
        [] => Err(format!(
            "no role {name} in the account named {account}; it has: {}",
            in_account.join(", ")
        )),
        many => Err(format!(
            "{role} is ambiguous; more than one account is named {account}: {}",
            many.join(", ")
        )),
    }
}

/// The name of the account `role` belongs to, when the server reports one.
pub fn account_name_of(
    roles: &[crate::proto::list_roles_response::item::Role],
    role: &str,
) -> Option<String> {
    roles
        .iter()
        .find(|r| r.name == role)
        .map(|r| r.account_name.clone())
        .filter(|n| !n.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role(name: &str, account_name: &str) -> crate::proto::list_roles_response::item::Role {
        crate::proto::list_roles_response::item::Role {
            name: name.to_owned(),
            description: String::new(),
            account_name: account_name.to_owned(),
        }
    }

    #[test]
    fn test_resolve_account_name() {
        let roles = [
            role("111111111111/Admin", "dev"),
            role("111111111111/ReadOnly", "dev"),
            role("222222222222/Admin", "prd"),
            role("333333333333/Admin", "twin"),
            role("444444444444/Admin", "twin"),
        ];
        assert_eq!(
            resolve_account_name(&roles, "dev/ReadOnly").unwrap(),
            "111111111111/ReadOnly"
        );
        assert_eq!(
            resolve_account_name(&roles, "prd/Admin").unwrap(),
            "222222222222/Admin"
        );
        assert_eq!(
            resolve_account_name(&roles, "222222222222/Admin").unwrap(),
            "222222222222/Admin"
        );
        assert_eq!(
            resolve_account_name(&roles, "custom/role").unwrap(),
            "custom/role"
        );
        assert!(
            resolve_account_name(&roles, "prd/ReadOnly")
                .unwrap_err()
                .contains("222222222222/Admin")
        );
        assert!(
            resolve_account_name(&roles, "twin/Admin")
                .unwrap_err()
                .contains("ambiguous")
        );
        assert!(may_name_account("dev/ReadOnly"));
        assert!(!may_name_account("111111111111/ReadOnly"));
        assert!(!may_name_account("auto"));
        assert_eq!(
            account_name_of(&roles, "222222222222/Admin").as_deref(),
            Some("prd")
        );
        assert_eq!(account_name_of(&roles, "999999999999/Admin"), None);
    }
}
