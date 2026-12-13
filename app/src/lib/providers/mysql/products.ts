import { product } from "../product";

export const mysql = product(
  new URL("../../../../../assets/providers/mysql.svg", import.meta.url),
  (languages) => languages.MySQL,
);

export const mariadb = product(
  new URL("../../../../../assets/providers/mariadb.svg", import.meta.url),
  (languages) => languages.MariaSQL,
);
