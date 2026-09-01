@main def main() = {
  val cpgFile = System.getenv("SINK_CPG")
  val outFile = System.getenv("SINK_OUT")
  importCpg(cpgFile)

  val out = new java.io.PrintWriter(outFile, "UTF-8")
  val rows = scala.collection.mutable.ListBuffer[String]()

  def esc(s: String): String = s.replace("\\", "\\\\").replace("\"", "'").replace("\n", " ")

  def emit(sinkType: String, f: String, l: Int, code: String): Unit =
    rows += s"""{"sink_type":"$sinkType","file":"$f","line":$l,"code":"${esc(code)}"}"""

  cpg.call.filter(c => Set("system","popen","check_output","check_call","Popen","getoutput","call","run").contains(c.name)).foreach { c =>
    emit("command_exec", c.method.filename, c.lineNumber.getOrElse(0), c.code)
  }
  cpg.call.filter(c => Set("eval","exec","execfile","compile").contains(c.name)).foreach { c =>
    emit("eval_exec", c.method.filename, c.lineNumber.getOrElse(0), c.code)
  }
  cpg.call.filter(c => Set("execute","executemany").contains(c.name)).foreach { c =>
    emit("sql_injection", c.method.filename, c.lineNumber.getOrElse(0), c.code)
  }
  cpg.call.filter(c => Set("write","write_text","write_bytes").contains(c.name)).foreach { c =>
    emit("file_write", c.method.filename, c.lineNumber.getOrElse(0), c.code)
  }
  cpg.call.name("open").foreach { c =>
    val isWrite = c.code.matches("(?s).*open\\([^)]*[\"'][wa][\"'].*")
    emit(if (isWrite) "file_write" else "path_traversal", c.method.filename, c.lineNumber.getOrElse(0), c.code)
  }

  out.println(rows.mkString("[", ",\n", "]"))
  out.close()
}
