// ==========================================
// ELEMENTS
// ==========================================

const uploadBtn = document.getElementById("uploadBtn");
const uploadMenu = document.getElementById("uploadMenu");

const analyzeBtn = document.getElementById("analyzeBtn");

const codeInput = document.getElementById("codeInput");

const resultBox = document.getElementById("resultBox");
let currentResults = [];

const resultButtons = document.querySelectorAll(".result-buttons button");


// ==========================================
// TOGGLE UPLOAD MENU
// ==========================================

uploadBtn.addEventListener("click", (e)=>{

    e.stopPropagation();

    uploadMenu.classList.toggle("active");

});


// ==========================================
// CLOSE MENU WHEN CLICKING OUTSIDE
// ==========================================

document.addEventListener("click", ()=>{

    uploadMenu.classList.remove("active");

});


// ==========================================
// FILE INPUTS
// ==========================================

const inputs = uploadMenu.querySelectorAll("input");


// ==========================================
// UPLOAD FILE
// ==========================================

inputs[0].addEventListener("change", ()=>{

    let formData = new FormData();

    formData.append("file", inputs[0].files[0]);

    fetch("/upload",{

        method:"POST",

        body:formData

    })

    .then(res=>res.json())

    .then(data=>{

        alert(data.message);
        showResults(data.findings);
        console.log(data.summary);
        console.log(data.risk_score);

    })
    .catch(err =>console.error(err));

});


// ==========================================
// UPLOAD FOLDER
// ==========================================

inputs[1].addEventListener("change", ()=>{

    let formData = new FormData();

    for(let file of inputs[1].files){

        formData.append("files",file);

    }

    fetch("/upload_folder", {
    method: "POST",
    body: formData
})
.then(res => res.json())
.then(data => {

    alert(data.message);

    showResults(data.findings);

    console.log(data.summary);

    console.log(data.risk_score);

})
.catch(err => console.error(err));
});


// ==========================================
// UPLOAD ZIP
// ==========================================

inputs[2].addEventListener("change", ()=>{

    let formData = new FormData();

    formData.append("zip",inputs[2].files[0]);

    fetch("/upload_zip", {

        method: "POST",

        body: formData

})

    .then(res => res.json())

    .then(data => {

        alert(data.message);

        showResults(data.findings);

        console.log(data.summary);

        console.log(data.risk_score);

})

    .catch(err => console.error(err));

});


// ==========================================
// ANALYZE CODE
// ==========================================

analyzeBtn.addEventListener("click", ()=>{

    let code = codeInput.value.trim();

    if(code===""){

        alert("Please paste some code.");

        return;

    }

    analyzeBtn.innerHTML="Analyzing...";

    analyzeBtn.disabled=true;

    fetch("/analyze",{

        method:"POST",

        headers:{

            "Content-Type":"application/json"

        },

        body:JSON.stringify({

            code:code

        })

    })

    .then(res=>res.json())

    .then(data => {

        showResults(data.findings);

        document.getElementById("aiSummary").innerText =
            data.summary;

    })

    .finally(()=>{

        analyzeBtn.innerHTML="Analyze";

        analyzeBtn.disabled=false;

    });

});


// ==========================================
// SHOW RESULTS
// ==========================================

function showResults(data){
    currentResults = data;

    resultBox.innerHTML="";
    if (!data || data.length === 0) {

    resultBox.innerHTML = `

        <div class="placeholder">

            <i class="fa-solid fa-circle-check"></i>

            <h2>No Vulnerabilities Found</h2>

        </div>

    `;

    return;

}

  

    data.forEach(item=>{

        let color="low";

        if(item.severity==="Critical") color="critical";

        if(item.severity==="High") color="high";

        if(item.severity==="Medium") color="medium";

        resultBox.innerHTML+=`

        <div class="result-card">

            <h3>${item.issue}</h3>

            <p><strong>Line :</strong> ${item.line}</p>

            <p><strong>Severity :</strong>

            <span class="severity ${color}">

            ${item.severity}

            </span>

            </p>

            <p><strong>Code :</strong></p>

            <pre>${item.code}</pre>

            <p><strong>Recommendation :</strong></p>

            <p>${item.recommendation}</p>
            <p><strong>AI Reasoning :</strong></p>

<p class="reasoning">

${item.reasoning}

</p>
<p><strong>Secure Rewrite :</strong></p>

<pre class="secure-code">

${item.secure_rewrite}

</pre>

        </div>

        `;

    });

}


// ==========================================
// CLEAR
// ==========================================

// ==========================================
// CLEAR
// ==========================================

resultButtons[2].addEventListener("click", () => {

    // Clear code input
    codeInput.value = "";

    // Clear stored results
    currentResults = [];

    // Clear vulnerability results
    resultBox.innerHTML = `
        <div class="placeholder">
            <i class="fa-solid fa-shield-halved"></i>
            <p>Analysis results will appear here after scanning your code.</p>
        </div>
    `;

    // Clear AI Executive Summary
    document.getElementById("aiSummary").innerText =
        "Executive summary will appear here...";

    // Clear AI Chat Question
    document.getElementById("chatQuestion").value = "";

    // Clear AI Chat Answer
    document.getElementById("chatAnswer").innerText =
        "AI response will appear here...";

});


// ==========================================
// DOWNLOAD JSON
// ==========================================

resultButtons[1].addEventListener("click", () => {

    if(currentResults.length === 0){
        alert("No analysis available.");
        return;
    }

    const blob = new Blob(
        [JSON.stringify(currentResults, null, 4)],
        {type:"application/json"}
    );

    const a = document.createElement("a");

    a.href = URL.createObjectURL(blob);

    a.download = "analysis.json";

    a.click();

});


// ==========================================
// DOWNLOAD PDF
// ==========================================

resultButtons[0].addEventListener("click", () => {

    if(currentResults.length === 0){
        alert("No analysis available.");
        return;
    }

    window.print();


});
document.getElementById("askAI").addEventListener("click", () => {

    const question = document.getElementById("chatQuestion").value.trim();

    if(question === ""){

        alert("Please enter a question.");

        return;

    }

    fetch("/chat",{

        method:"POST",

        headers:{
            "Content-Type":"application/json"
        },

        body:JSON.stringify({
            question:question
        })

    })

   .then(async (res) => {

        const data = await res.json();

        console.log("SERVER RESPONSE:", data);

        if (!res.ok) {
        alert("Backend Error:\n" + JSON.stringify(data));
        return;
        }

        

        document.getElementById("chatAnswer").innerText =
        data.answer;

    })
    .catch(err => {
        console.error(err);
        alert(err);
   });
   });
