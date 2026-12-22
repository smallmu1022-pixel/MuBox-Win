const greeting = document.getElementById("greeting");
const nameInput = document.getElementById("name");

document.getElementById("greet").addEventListener("click", async () => {
  const name = nameInput.value.trim();
  try {
    // Bound Go method: App.Greet (see app.go)
    greeting.textContent = await window.go.main.App.Greet(name);
  } catch {
    greeting.textContent = `Hello ${name || "MuBox"}, welcome to MuBox-Win!`;
  }
});
