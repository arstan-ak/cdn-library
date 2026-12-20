import fetch from "node-fetch";

const MUTATION = `
  mutation CreateUser($name: String!, $email: String!) {
    createUser(name: $name, email: $email) {
      id
      name
      email
    }
  }
`;

// runMutation.js (continued)

const ENDPOINT = "http://localhost:4000/graphql"; // Replace with your actual endpoint

async function runMutation() {
  const variables = {
    name: "Jane Doe",
    email: "jane.doe@example.com",
  };

  try {
    const response = await fetch(ENDPOINT, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        // Add any necessary authorization headers here
      },
      body: JSON.stringify({
        query: MUTATION,
        variables: variables,
      }),
    });

    const data = await response.json();
    console.log("Mutation response data:", data);

    if (data.errors) {
      console.error("GraphQL errors:", data.errors);
    }
  } catch (error) {
    console.error("Error fetching GraphQL data:", error);
  }
}

runMutation();
