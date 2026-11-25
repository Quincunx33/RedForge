<?php
echo $_GET["name"];
include $_GET["page"];
mysqli_query($link, "SELECT * FROM notes WHERE id = " . $_GET["id"]);
